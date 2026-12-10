'use strict';
// سيرفر الترخيص v2 — تخزين Postgres خارجي + مفاتيح Ed25519 من متغيرات البيئة.
// بلا أي اعتماد على اللابتوب أو ملفات محلية: كل الحالة في Postgres على Northflank.
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const pgstore = require('./pgstore');
const { loadKeys } = require('./keys');
const { signToken, verifyToken, hashDevice, randomKey } = require('./license');
const { validateLicenseEdit } = require('./license-edit');
const { createBackup, validateBackup, MAX_ACTIVITY_LOG } = require('./backup');

const MAX_BACKUP_BODY_BYTES = 2 * 1024 * 1024;
const PORT = Number(process.env.PORT || 8787);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
const TOKEN_TTL_MS = Number(process.env.TOKEN_TTL_DAYS || 7) * 86400000;
const OFFLINE_GRACE_MS = Number(process.env.OFFLINE_GRACE_DAYS || 3) * 86400000;
// صحة الجهاز: online أقل من دقيقتين، idle من دقيقتين إلى أقل من 10 دقائق، offline بعد ذلك.
const DEVICE_ONLINE_MS = 2 * 60 * 1000;
const DEVICE_IDLE_MS = 10 * 60 * 1000;
const LEGACY_ADMIN_TOKEN = '2lqhyo7uvtnizp41asgmr0593xbk8w6cjefd';

// أولوية المصادقة: متغير البيئة، ثم الرمز الدائم في Postgres، ثم القديم للتوافق.
let adminAuth = { source: 'legacy', token: LEGACY_ADMIN_TOKEN };

const keys = loadKeys(DATA_DIR);

async function initDb() {
  const cs = process.env.DATABASE_URL;
  if (!cs) throw new Error('DATABASE_URL غير مضبوط — السيرفر يتطلب Postgres خارجي');
  pgstore.init(cs);
  const pool = pgstore.getPool();
  const sqlPath = path.join(__dirname, '..', 'migrations', '001_init.sql');
  const sql = fs.readFileSync(sqlPath, 'utf8');
  await pool.query(sql);
  await loadAdminAuth();
  console.log('[db] Postgres جاهز (الجداول مُهيّأة)');
  console.log('[admin] token source:', adminAuth.source);
}

async function loadAdminAuth() {
  const envToken = String(process.env.ADMIN_TOKEN || '');
  if (envToken) {
    adminAuth = { source: 'env', token: envToken };
    return;
  }
  const dbToken = await pgstore.getSetting('admin_token');
  adminAuth = dbToken
    ? { source: 'db', token: dbToken }
    : { source: 'legacy', token: LEGACY_ADMIN_TOKEN };
}

function adminSecurityStatus() {
  return {
    ok: true,
    token_source: adminAuth.source,
    masked_last4: adminAuth.token.slice(-4),
    environment_override: adminAuth.source === 'env',
  };
}

function isAdminRequest(req) {
  const h = String(req.headers.authorization || '');
  if (!h.startsWith('Bearer ')) return false;
  const supplied = Buffer.from(h.slice(7));
  const expected = Buffer.from(adminAuth.token);
  return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
}

function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8' });
  return res.end(body);
}

function readBody(req, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooLarge = false;
    const chunks = [];
    const declaredSize = Number(req.headers['content-length'] || 0);
    if (declaredSize > maxBytes) {
      const error = new Error('body too large');
      error.statusCode = 413;
      // نستهلك الطلب بلا تخزين بدل قطع الاتصال قبل وصول استجابة JSON.
      req.resume();
      reject(error);
      return;
    }
    req.on('data', (chunk) => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > maxBytes) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooLarge) {
        const error = new Error('body too large');
        error.statusCode = 413;
        reject(error);
        return;
      }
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

function deviceStatus(lastSeen, now = Date.now()) {
  const seen = Number(lastSeen);
  if (!Number.isFinite(seen) || seen <= 0) return 'offline';
  const age = Math.max(0, now - seen);
  if (age < DEVICE_ONLINE_MS) return 'online';
  if (age < DEVICE_IDLE_MS) return 'idle';
  return 'offline';
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const route = `${req.method} ${url.pathname}`;

  if (route === 'GET /health') {
    let dbOk = false;
    try {
      const pool = pgstore.getPool();
      if (pool) { await pool.query('SELECT 1'); dbOk = true; }
    } catch {}
    return json(res, dbOk ? 200 : 503, { ok: dbOk, db: dbOk ? 'postgres' : 'down', t: Date.now() });
  }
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
    const lic = await pgstore.getLicenseByKey(String(b.key).trim().toUpperCase());
    if (!lic) return json(res, 404, { error: 'invalid key' });
    if (lic.revoked) return json(res, 403, { error: 'revoked' });
    const now = Date.now();
    if (lic.expiresAt && lic.expiresAt < now) return json(res, 403, { error: 'expired' });
    const dh = hashDevice(b.device_id);
    const acts = await pgstore.activations(lic.id);
    const existing = acts.find((a) => a.device_hash === dh);
    if (!existing && acts.length >= lic.maxDevices) {
      return json(res, 409, { error: 'device limit reached', maxDevices: lic.maxDevices });
    }
    await pgstore.upsertActivation(lic.id, dh, String(b.device_label || '').slice(0, 120));
    await pgstore.logActivity('activate', 'key=' + String(b.key).slice(0, 8) + '…');
    return json(res, 200, { token: issueToken(lic, dh), plan: lic.plan, features: lic.features });
  }

  if (route === 'POST /refresh') {
    const b = await readBody(req);
    const payload = verifyToken(b.token, keys.publicKey);
    if (!payload) return json(res, 401, { error: 'bad token' });
    if (!b.device_id || hashDevice(b.device_id) !== payload.dev) {
      return json(res, 403, { error: 'device mismatch' });
    }
    const lic = await pgstore.getLicenseById(payload.sub);
    if (!lic || lic.revoked) return json(res, 403, { error: 'revoked' });
    const now = Date.now();
    if (lic.expiresAt && lic.expiresAt < now) return json(res, 403, { error: 'expired' });
    await pgstore.updateLastSeen(lic.id, payload.dev);
    await pgstore.logActivity('refresh', 'license=' + payload.sub);
    return json(res, 200, { token: issueToken(lic, payload.dev), plan: lic.plan, features: lic.features });
  }

  if (url.pathname.startsWith('/admin')) {
    if (!isAdminRequest(req)) return json(res, 401, { error: 'unauthorized' });

    if (route === 'GET /admin/security/status') {
      return json(res, 200, adminSecurityStatus());
    }
    if (route === 'POST /admin/security/rotate-token') {
      const previousSource = adminAuth.source;
      const envToken = String(process.env.ADMIN_TOKEN || '');
      const newToken = crypto.randomBytes(24).toString('hex');
      await pgstore.setSetting('admin_token', newToken);
      adminAuth = envToken
        ? { source: 'env', token: envToken }
        : { source: 'db', token: newToken };
      // لا تُسجّل قيمة الرمز ولا أي جزء منه في سجل النشاط.
      await pgstore.logActivity('admin_token_rotate', 'stored=postgres;previous_source=' + previousSource);
      const environmentNote = envToken
        ? 'ADMIN_TOKEN مضبوط في البيئة وهو ما يزال الرمز المقبول. حُفظ الرمز الجديد في Postgres، ولن يُستخدم حتى إزالة متغير البيئة وإعادة تشغيل الخادم.'
        : '';
      res.setHeader('Cache-Control', 'no-store');
      return json(res, 200, {
        ok: true,
        rotated: true,
        // يُعاد مرة واحدة ليحفظه عميل الإدارة؛ لا يظهر في status أو السجلات.
        token: newToken,
        masked: '...' + newToken.slice(-4),
        token_source: adminAuth.source,
        environment_note: environmentNote,
      });
    }

    if (route === 'GET /admin/backup/export') {
      // لا تُقرأ متغيرات البيئة أو مفاتيح التوقيع هنا؛ createBackup ينسخ حقولاً مسموحة فقط.
      const [licenses, activations, activityLog] = await Promise.all([
        pgstore.listLicenses(),
        pgstore.listActivations(),
        pgstore.recentLog(MAX_ACTIVITY_LOG),
      ]);
      return json(res, 200, createBackup(licenses, activations, activityLog));
    }
    if (route === 'POST /admin/backup/import') {
      const input = await readBody(req, MAX_BACKUP_BODY_BYTES);
      const { backup, options } = validateBackup(input);
      const summary = await pgstore.restoreBackup(backup, options);
      return json(res, 200, { ok: true, version: backup.version, ...summary });
    }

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
      await pgstore.saveLicense(lic);
      await pgstore.logActivity('create', 'plan=' + lic.plan);
      return json(res, 201, lic);
    }
    if (route === 'GET /admin/licenses') {
      return json(res, 200, await pgstore.listLicenses());
    }
    if (route === 'GET /admin/devices') {
      const now = Date.now();
      const devices = await pgstore.listDevices();
      return json(res, 200, devices.map(d => ({ ...d, status: deviceStatus(d.last_seen, now) })));
    }
    const mEdit = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/edit$/);
    if (req.method === 'POST' && mEdit) {
      const b = await readBody(req);
      const result = validateLicenseEdit(b);
      if (!result.ok) return json(res, 400, { error: result.error });
      const updated = await pgstore.updateLicense(mEdit[1], result.patch);
      if (!updated) return json(res, 404, { error: 'license not found' });
      await pgstore.logActivity('edit', mEdit[1]);
      return json(res, 200, updated);
    }
    const mDuplicate = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/duplicate$/);
    if (req.method === 'POST' && mDuplicate) {
      const source = await pgstore.getLicenseById(mDuplicate[1]);
      if (!source) return json(res, 404, { error: 'license not found' });
      const prefix = String(source.key || 'SND').split('-')[0] || 'SND';
      const duplicate = {
        id: crypto.randomUUID(),
        key: randomKey(prefix),
        plan: source.plan,
        features: Array.isArray(source.features) ? [...source.features] : [],
        maxDevices: source.maxDevices,
        durationDays: source.durationDays,
        createdAt: Date.now(),
        expiresAt: source.expiresAt,
        revoked: !!source.revoked,
        note: source.note || '',
      };
      await pgstore.saveLicense(duplicate);
      await pgstore.logActivity('duplicate', mDuplicate[1]);
      return json(res, 201, duplicate);
    }
    const mRevoke = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/revoke$/);
    if (req.method === 'POST' && mRevoke) {
      await pgstore.setRevoked(mRevoke[1], true);
      await pgstore.logActivity('revoke', mRevoke[1]);
      return json(res, 200, { ok: true });
    }
    const mUnrevoke = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/unrevoke$/);
    if (req.method === 'POST' && mUnrevoke) {
      await pgstore.setRevoked(mUnrevoke[1], false);
      await pgstore.logActivity('unrevoke', mUnrevoke[1]);
      return json(res, 200, { ok: true });
    }
    const mDel = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/delete$/);
    if (req.method === 'DELETE' && mDel) {
      await pgstore.deleteLicense(mDel[1]);
      await pgstore.logActivity('delete', mDel[1]);
      return json(res, 200, { ok: true });
    }
    const mActs = url.pathname.match(/^\/admin\/licenses\/([^/]+)\/activations$/);
    if (req.method === 'GET' && mActs) {
      return json(res, 200, await pgstore.activations(mActs[1]));
    }
    const mDelAct = url.pathname.match(/^\/admin\/activations\/([^/]+)\/([^/]+)$/);
    if (req.method === 'DELETE' && mDelAct) {
      await pgstore.removeActivation(mDelAct[1], mDelAct[2]);
      await pgstore.logActivity('undevice', mDelAct[1]);
      return json(res, 200, { ok: true });
    }
    if (req.method === 'GET' && url.pathname === '/admin/stats') {
      const all = await pgstore.listLicenses();
      const total = all.length;
      const active = all.filter(l => !l.revoked).length;
      const revoked = all.filter(l => l.revoked).length;
      const devices = await pgstore.countActivations();
      const expiring = all.filter(l => !l.revoked && l.expiresAt && l.expiresAt < Date.now() + 604800000).length;
      return json(res, 200, { total, active, revoked, devices, expiring });
    }
    if (req.method === 'GET' && url.pathname === '/admin/activity-summary') {
      const days = Math.min(30, Math.max(1, Math.trunc(Number(url.searchParams.get('days'))) || 7));
      return json(res, 200, await pgstore.activitySummary(days));
    }
    if (req.method === 'GET' && url.pathname === '/admin/log') {
      return json(res, 200, await pgstore.recentLog(100));
    }
    return json(res, 404, { error: 'unknown admin route' });
  }

  return json(res, 404, { error: 'not found' });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((e) => json(res, Number(e.statusCode) || 400, { error: String(e.message || e) }));
});

(async () => {
  try {
    await initDb();
    console.log('[keys] source:', keys.source);
    server.listen(PORT, '0.0.0.0', () => {
      console.log(`license server (Postgres) on http://0.0.0.0:${PORT}`);
    });
  } catch (e) {
    console.error('[fatal] فشل تهيئة قاعدة البيانات:', e.message);
    console.error(e.stack);
    process.exitCode = 1;
  }
})();

process.on('unhandledRejection', (r, p) => {
  console.error('[fatal-unhandled]', r && (r.message || r));
  console.error(r && r.stack);
});

process.on('SIGTERM', async () => {
  try { await pgstore.getPool().end(); } catch {}
  process.exit(0);
});
