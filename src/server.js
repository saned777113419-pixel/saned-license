'use strict';
// سيرفر الترخيص: تفعيل مفتاح، إصدار توكن Ed25519، تجديد، إلغاء — تخزين JSON بلا اعتماديات
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const store = require('./store');
const { ensureKeyPair, signToken, verifyToken, hashDevice, randomKey } = require('./license');

const PORT = Number(process.env.PORT || 8787);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
const TOKEN_TTL_MS = Number(process.env.TOKEN_TTL_DAYS || 7) * 86400000;
const OFFLINE_GRACE_MS = Number(process.env.OFFLINE_GRACE_DAYS || 3) * 86400000;

const db = store.openDb(path.join(DATA_DIR, 'licenses.json'));
const keys = ensureKeyPair(DATA_DIR);

function adminToken() {
  const f = path.join(DATA_DIR, 'admin_token.txt');
  if (fs.existsSync(f)) return fs.readFileSync(f, 'utf-8').trim();
  const t = crypto.randomBytes(24).toString('hex');
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(f, t, { mode: 0o600 });
  return t;
}
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '2lqhyo7uvtnizp41asgmr0593xbk8w6cjefd';

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8' });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 65536) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
      catch { reject(new Error('invalid json')); }
    });
    req.on('error', reject);
  });
}

function issueToken(lic, deviceHash) {
  const now = Date.now();
  const perpetual = !lic.expiresAt && (!lic.durationDays || Number(lic.durationDays) === 0);
  const licExp = perpetual ? 0 : (lic.expiresAt || (now + lic.durationDays * 86400000));
  const exp = perpetual ? (now + TOKEN_TTL_MS) : Math.min(licExp, now + TOKEN_TTL_MS);
  return signToken({ v: 1, sub: lic.id, plan: lic.plan, feat: lic.features, dev: deviceHash, licExp, iat: now, exp }, keys.privateKey);
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const route = `${req.method} ${url.pathname}`;

  if (route === 'GET /health') return json(res, 200, { ok: true, t: Date.now() });
  if (route === 'GET /pubkey') {
    return json(res, 200, { publicKey: keys.publicKey, tokenTtlMs: TOKEN_TTL_MS, offlineGraceMs: OFFLINE_GRACE_MS });
  }
  if (route === 'GET /admin/ui') {
    const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'));
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    return res.end(html);
  }

  if (route === 'POST /activate') {
    const b = await readBody(req);
    if (!b.key || !b.device_id) return json(res, 400, { error: 'key and device_id required' });
    const lic = store.getLicenseByKey(db, String(b.key).trim().toUpperCase());
    if (!lic) return json(res, 404, { error: 'invalid key' });
    if (lic.revoked) return json(res, 403, { error: 'revoked' });
    const now = Date.now();
    if (lic.expiresAt && lic.expiresAt < now) return json(res, 403, { error: 'expired' });
    const dh = hashDevice(b.device_id);
    const acts = store.activations(db, lic.id);
    const existing = acts.find((a) => a.device_hash === dh);
    if (!existing && acts.length >= lic.maxDevices) {
      return json(res, 409, { error: 'device limit reached', maxDevices: lic.maxDevices });
    }
    store.upsertActivation(db, lic.id, dh, String(b.device_label || '').slice(0, 120));
    store.logActivity(db, 'activate', 'key=' + String(b.key).slice(0, 8) + '…');
    return json(res, 200, { token: issueToken(lic, dh), plan: lic.plan, features: lic.features });
  }

  if (route === 'POST /refresh') {
    const b = await readBody(req);
    const payload = verifyToken(b.token, keys.publicKey);
    if (!payload) return json(res, 401, { error: 'bad token' });
    if (!b.device_id || hashDevice(b.device_id) !== payload.dev) {
      return json(res, 403, { error: 'device mismatch' });
    }
    const lic = store.getLicenseById(db, payload.sub);
    if (!lic || lic.revoked) return json(res, 403, { error: 'revoked' });
    const now = Date.now();
    if (lic.expiresAt && lic.expiresAt < now) return json(res, 403, { error: 'expired' });
    store.updateLastSeen(db, lic.id, payload.dev);
    store.logActivity(db, 'refresh', 'license=' + payload.sub);
    return json(res, 200, { token: issueToken(lic, payload.dev), plan: lic.plan, features: lic.features });
  }

  if (url.pathname.startsWith('/admin')) {
    const h = String(req.headers.authorization || '');
    let isAdmin = false;
    if (h.startsWith('Bearer ')) {
      try { isAdmin = crypto.timingSafeEqual(Buffer.from(h.slice(7)), Buffer.from(ADMIN_TOKEN)); } catch {}
    }
    if (!isAdmin) return json(res, 401, { error: 'unauthorized' });

    if (route === 'POST /admin/licenses') {
      const b = await readBody(req);
      const lic = {
        id: crypto.randomUUID(),
        key: randomKey(b.prefix || 'SND'),
        plan: String(b.plan || 'basic'),
        features: Array.isArray(b.features) ? b.features : [],
        maxDevices: Number(b.max_devices || 1),
        durationDays: Number(b.duration_days || 30),
        createdAt: Date.now(),
        expiresAt: b.duration_days === 0 ? null : Date.now() + Number(b.duration_days || 30) * 86400000,
        note: String(b.note || ''),
      };
      store.saveLicense(db, lic);
      store.logActivity(db, 'create', 'plan=' + lic.plan);
      return json(res, 201, lic);
    }
    if (route === 'GET /admin/licenses') {
      return json(res, 200, store.listLicenses(db));
    }
    const mRevoke = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/revoke$/);
    if (req.method === 'POST' && mRevoke) {
      store.setRevoked(db, mRevoke[1], true);
      store.logActivity(db, 'revoke', mRevoke[1]);
      return json(res, 200, { ok: true });
    }
    const mUnrevoke = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/unrevoke$/);
    if (req.method === 'POST' && mUnrevoke) {
      store.setRevoked(db, mUnrevoke[1], false);
      store.logActivity(db, 'unrevoke', mUnrevoke[1]);
      return json(res, 200, { ok: true });
    }
    const mDel = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/delete$/);
    if (req.method === 'DELETE' && mDel) {
      store.deleteLicense(db, mDel[1]);
      store.logActivity(db, 'delete', mDel[1]);
      return json(res, 200, { ok: true });
    }
    const mActs = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/activations$/);
    if (req.method === 'GET' && mActs) {
      return json(res, 200, store.activations(db, mActs[1]));
    }
    const mDelAct = url.pathname.match(/^\/admin\/activations\/([^/]+)\/([^/]+)$/);
    if (req.method === 'DELETE' && mDelAct) {
      store.removeActivation(db, mDelAct[1], mDelAct[2]);
      store.logActivity(db, 'undevice', mDelAct[1]);
      return json(res, 200, { ok: true });
    }
    if (req.method === 'GET' && url.pathname === '/admin/stats') {
      const all = store.listLicenses(db);
      const total = all.length;
      const active = all.filter(l => !l.revoked).length;
      const revoked = all.filter(l => l.revoked).length;
      const devices = Object.keys(db.data.activations || {}).length;
      const expiring = all.filter(l => !l.revoked && l.expiresAt && l.expiresAt < Date.now() + 604800000).length;
      return json(res, 200, { total, active, revoked, devices, expiring });
    }
    if (req.method === 'GET' && url.pathname === '/admin/log') {
      return json(res, 200, (db.data.activity_log || []).slice(0, 100));
    }
    return json(res, 404, { error: 'unknown admin route' });
  }

  return json(res, 404, { error: 'not found' });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => json(res, 400, { error: String(e.message || e) }));
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`license server on http://0.0.0.0:${PORT}`);
  console.log(`admin token file: ${path.join(DATA_DIR, 'admin_token.txt')}`);
});
