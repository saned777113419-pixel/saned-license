'use strict';
// سيرفر الترخيص: تفعيل مفتاح، إصدار توكن Ed25519، تجديد، إلغاء
// التشغيل: node src/server.js
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { openDb, rowToLicense } = require('./store');
const { ensureKeyPair, signToken, verifyToken, hashDevice } = require('./license');

const PORT = Number(process.env.PORT || 8787);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
const TOKEN_TTL_MS = Number(process.env.TOKEN_TTL_DAYS || 7) * 86400000;
const OFFLINE_GRACE_MS = Number(process.env.OFFLINE_GRACE_DAYS || 3) * 86400000;

const db = openDb(path.join(DATA_DIR, 'licenses.db'));
const keys = ensureKeyPair(DATA_DIR);
const { logActivity } = require('./store');

function adminToken() {
  const f = path.join(DATA_DIR, 'admin_token.txt');
  if (fs.existsSync(f)) return fs.readFileSync(f, 'utf8').trim();
  const t = crypto.randomBytes(24).toString('hex');
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(f, t, { mode: 0o600 });
  return t;
}
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || adminToken();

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

function isAdmin(req) {
  const h = String(req.headers.authorization || '');
  if (!h.startsWith('Bearer ')) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(h.slice(7)), Buffer.from(ADMIN_TOKEN));
  } catch (ignored) {
    return false;
  }
}

function findLicenseByKey(key) {
  const row = db.prepare('SELECT * FROM licenses WHERE key = ?').get(String(key || '').trim().toUpperCase());
  return rowToLicense(row);
}

function activations(licenseId) {
  return db.prepare('SELECT * FROM activations WHERE license_id = ?').all(licenseId);
}

function issueToken(lic, deviceHash) {
  const now = Date.now();
  const perpetual = !lic.expiresAt && (!lic.durationDays || Number(lic.durationDays) === 0);
  // للترخيص الدائم: licExp = 0 (يعني بلا نهاية)، وexp نافذة تجديد عادية
  const licExp = perpetual ? 0 : (lic.expiresAt || (now + lic.durationDays * 86400000));
  const exp = perpetual ? (now + TOKEN_TTL_MS) : Math.min(licExp, now + TOKEN_TTL_MS);
  return signToken({
    v: 1,
    sub: lic.id,
    plan: lic.plan,
    feat: lic.features,
    dev: deviceHash,
    licExp,
    iat: now,
    exp,
  }, keys.privateKey);
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const route = `${req.method} ${url.pathname}`;

  if (route === 'GET /health') return json(res, 200, { ok: true, t: Date.now() });
  if (route === 'GET /pubkey') {
    return json(res, 200, {
      publicKey: keys.publicKey,
      tokenTtlMs: TOKEN_TTL_MS,
      offlineGraceMs: OFFLINE_GRACE_MS,
    });
  }

  // لوحة التحكم (الصفحة نفسها عامة؛ واجهات API الداخلية محمية برمز الإدارة)
  if (route === 'GET /admin/ui') {
    const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'admin.html'));
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    return res.end(html);
  }

  // ---- تفعيل: مفتاح + معرّف جهاز -> توكن ----
  if (route === 'POST /activate') {
    const b = await readBody(req);
    if (!b.key || !b.device_id) return json(res, 400, { error: 'key and device_id required' });
    const lic = findLicenseByKey(b.key);
    if (!lic) return json(res, 404, { error: 'invalid key' });
    if (lic.revoked) return json(res, 403, { error: 'revoked' });
    const now = Date.now();
    if (lic.expiresAt && lic.expiresAt < now) return json(res, 403, { error: 'expired' });
    const dh = hashDevice(b.device_id);
    const acts = activations(lic.id);
    const existing = acts.find((a) => a.device_hash === dh);
    if (!existing && acts.length >= lic.maxDevices) {
      return json(res, 409, { error: 'device limit reached', maxDevices: lic.maxDevices });
    }
    if (existing) {
      db.prepare('UPDATE activations SET last_seen = ? WHERE license_id = ? AND device_hash = ?')
        .run(now, lic.id, dh);
    } else {
      db.prepare('INSERT INTO activations (license_id, device_hash, device_label, activated_at, last_seen) VALUES (?,?,?,?,?)')
        .run(lic.id, dh, String(b.device_label || '').slice(0, 120), now, now);
    }
    logActivity(db, 'activate', 'key=' + String(b.key).slice(0, 8) + '… dev=' + String(b.device_label || b.device_id || '').slice(0, 40));
    return json(res, 200, { token: issueToken(lic, dh), plan: lic.plan, features: lic.features });
  }

  // ---- تجديد: توكن صالح + نفس الجهاز -> توكن جديد ----
  if (route === 'POST /refresh') {
    const b = await readBody(req);
    const payload = verifyToken(b.token, keys.publicKey);
    if (!payload) return json(res, 401, { error: 'bad token' });
    if (!b.device_id || hashDevice(b.device_id) !== payload.dev) {
      return json(res, 403, { error: 'device mismatch' });
    }
    const lic = rowToLicense(db.prepare('SELECT * FROM licenses WHERE id = ?').get(payload.sub));
    if (!lic || lic.revoked) return json(res, 403, { error: 'revoked' });
    const now = Date.now();
    if (lic.expiresAt && lic.expiresAt < now) return json(res, 403, { error: 'expired' });
    db.prepare('UPDATE activations SET last_seen = ? WHERE license_id = ? AND device_hash = ?')
      .run(now, lic.id, payload.dev);
    logActivity(db, 'refresh', 'license=' + payload.sub);
    return json(res, 200, { token: issueToken(lic, payload.dev), plan: lic.plan, features: lic.features });
  }

  // ---- واجهات الإدارة ----
  if (url.pathname.startsWith('/admin')) {
    if (!isAdmin(req)) return json(res, 401, { error: 'unauthorized' });
    if (route === 'POST /admin/licenses') {
      const b = await readBody(req);
      const { randomKey } = require('./license');
      const lic = {
        id: crypto.randomUUID(),
        key: randomKey(b.prefix || 'SND'),
        plan: String(b.plan || 'basic'),
        features: JSON.stringify(Array.isArray(b.features) ? b.features : []),
        maxDevices: Number(b.max_devices || 1),
        durationDays: Number(b.duration_days || 30),
        createdAt: Date.now(),
        expiresAt: b.duration_days === 0 ? null : Date.now() + Number(b.duration_days || 30) * 86400000,
        note: String(b.note || ''),
      };
      db.prepare(`INSERT INTO licenses (id,key,plan,features,max_devices,duration_days,created_at,expires_at,note)
                  VALUES (?,?,?,?,?,?,?,?,?)`)
        .run(lic.id, lic.key, lic.plan, lic.features, lic.maxDevices, lic.durationDays, lic.createdAt, lic.expiresAt, lic.note);
      logActivity(db, 'create', 'plan=' + lic.plan + ' note=' + (lic.note || ''));
      return json(res, 201, lic);
    }
    if (route === 'GET /admin/licenses') {
      const rows = db.prepare('SELECT * FROM licenses ORDER BY created_at DESC').all().map(rowToLicense);
      return json(res, 200, rows);
    }
    const mRevoke = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/revoke$/);
    if (req.method === 'POST' && mRevoke) {
      db.prepare('UPDATE licenses SET revoked = 1 WHERE id = ?').run(mRevoke[1]);
      logActivity(db, 'revoke', 'license=' + mRevoke[1]);
      return json(res, 200, { ok: true });
    }
    const mUnrevoke = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/unrevoke$/);
    if (req.method === 'POST' && mUnrevoke) {
      db.prepare('UPDATE licenses SET revoked = 0 WHERE id = ?').run(mUnrevoke[1]);
      logActivity(db, 'unrevoke', 'license=' + mUnrevoke[1]);
      return json(res, 200, { ok: true });
    }
    const mDel = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/delete$/);
    if (req.method === 'DELETE' && mDel) {
      db.prepare('DELETE FROM activations WHERE license_id = ?').run(mDel[1]);
      db.prepare('DELETE FROM licenses WHERE id = ?').run(mDel[1]);
      logActivity(db, 'delete', 'license=' + mDel[1]);
      return json(res, 200, { ok: true });
    }
    const mEdit = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/edit$/);
    if (req.method === 'POST' && mEdit) {
      const b = await readBody(req);
      db.prepare('UPDATE licenses SET note = ? WHERE id = ?').run(String(b.note || ''), mEdit[1]);
      logActivity(db, 'edit', 'license=' + mEdit[1]);
      return json(res, 200, { ok: true });
    }
    const mActs = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/activations$/);
    if (req.method === 'GET' && mActs) {
      return json(res, 200, activations(mActs[1]));
    }
    const mDelAct = url.pathname.match(/^\/admin\/activations\/([^/]+)\/([^/]+)$/);
    if (req.method === 'DELETE' && mDelAct) {
      db.prepare('DELETE FROM activations WHERE license_id = ? AND device_hash = ?').run(mDelAct[1], mDelAct[2]);
      logActivity(db, 'undevice', mDelAct[1] + '/' + mDelAct[2]);
      return json(res, 200, { ok: true });
    }
    if (req.method === 'GET' && url.pathname === '/admin/stats') {
      const total = db.prepare('SELECT COUNT(*) c FROM licenses').get().c;
      const active = db.prepare('SELECT COUNT(*) c FROM licenses WHERE revoked=0').get().c;
      const revoked = db.prepare('SELECT COUNT(*) c FROM licenses WHERE revoked=1').get().c;
      const devices = db.prepare('SELECT COUNT(*) c FROM activations').get().c;
      const expiring = db.prepare(
        'SELECT COUNT(*) c FROM licenses WHERE revoked=0 AND expires_at IS NOT NULL AND expires_at < ? + 604800000'
      ).get(Date.now()).c;
      return json(res, 200, { total, active, revoked, devices, expiring });
    }
    if (req.method === 'GET' && url.pathname === '/admin/log') {
      const rows = db.prepare('SELECT * FROM activity_log ORDER BY ts DESC LIMIT 100').all();
      return json(res, 200, rows);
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
  console.log(`public key: ${path.join(DATA_DIR, 'ed25519_public.pem')}`);
});
