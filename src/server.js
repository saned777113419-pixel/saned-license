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
const {
  PACKAGE_NAME: RELEASE_PACKAGE,
  normalizeVersionName,
  validateReleaseUpdate,
  publicRelease,
} = require('./release');
const { validateOrderTelemetry } = require('./order-telemetry');
const { cleanDetail, validateDiagnostics } = require('./diagnostics');
const {
  validateControlBody,
  validateDeviceBody,
  directivesFromRows,
} = require('./remote-features');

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
  const migrationsDir = path.join(__dirname, '..', 'migrations');
  const migrationFiles = fs.readdirSync(migrationsDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.sql'))
    .map((entry) => entry.name)
    .sort();
  for (const file of migrationFiles) {
    // ترتيب أسماء الملفات هو ترتيب التنفيذ، مع توحيد نهايات الأسطر إلى Unix.
    const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8').replace(/\r\n?/g, '\n');
    await pool.query(sql);
  }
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

const HEARTBEAT_FIELDS = new Set([
  'device_id', 'token', 'app_version', 'saned_version', 'license_exp',
  'OkK', 'features', 'hooks_captured',
]);
const HEARTBEAT_FEATURE_FIELDS = ['accept', 'reject', 'menu', 'spoof'];

// لا تُنسخ كائنات العميل كما هي: الحقول المسموحة فقط، وبأنواع صارمة.
function validateHeartbeatBody(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new Error('invalid heartbeat body');
  }
  for (const key of Object.keys(body)) {
    if (!HEARTBEAT_FIELDS.has(key)) throw new Error('unknown heartbeat field: ' + key);
  }
  const required = ['device_id', 'token', 'app_version', 'saned_version', 'license_exp', 'features', 'hooks_captured'];
  for (const key of required) {
    if (!Object.hasOwn(body, key)) throw new Error('missing heartbeat field: ' + key);
  }
  for (const key of ['device_id', 'token', 'app_version', 'saned_version']) {
    if (typeof body[key] !== 'string' || !body[key].trim()) {
      throw new Error('invalid heartbeat field: ' + key);
    }
  }
  if (body.device_id.length > 512 || body.token.length > 16384
      || body.app_version.length > 64 || body.saned_version.length > 64) {
    throw new Error('heartbeat field too long');
  }
  if (!Number.isSafeInteger(body.license_exp) || body.license_exp < 0) {
    throw new Error('invalid license_exp');
  }
  if (Object.hasOwn(body, 'OkK') && typeof body.OkK !== 'boolean') {
    throw new Error('invalid OkK');
  }
  if (typeof body.hooks_captured !== 'boolean') {
    throw new Error('invalid hooks_captured');
  }
  if (!body.features || typeof body.features !== 'object' || Array.isArray(body.features)) {
    throw new Error('invalid features');
  }
  const allowedFeatureFields = new Set(HEARTBEAT_FEATURE_FIELDS);
  for (const key of Object.keys(body.features)) {
    if (!allowedFeatureFields.has(key)) throw new Error('unknown heartbeat feature: ' + key);
  }
  const features = {};
  for (const key of HEARTBEAT_FEATURE_FIELDS) {
    if (typeof body.features[key] !== 'boolean') {
      throw new Error('invalid heartbeat feature: ' + key);
    }
    features[key] = body.features[key];
  }
  return {
    deviceId: body.device_id,
    token: body.token,
    appVersion: body.app_version.trim().slice(0, 64),
    sanedVersion: body.saned_version.trim().slice(0, 64),
    licenseExp: body.license_exp,
    features,
    hooksCaptured: body.hooks_captured,
  };
}

function deviceStatus(lastSeen, now = Date.now()) {
  const seen = Number(lastSeen);
  if (!Number.isFinite(seen) || seen <= 0) return 'offline';
  const age = Math.max(0, now - seen);
  if (age < DEVICE_ONLINE_MS) return 'online';
  if (age < DEVICE_IDLE_MS) return 'idle';
  return 'offline';
}

// مقارنة رقمية للإصدار العام: الجهاز الأحدث لا يُصنّف خطأً بأنه بانتظار تحديث.
function telemetryUpdatePending(device) {
  if (device.pending_update) return true;
  const current = normalizeVersionName(String(device.app_version || ''));
  const latest = normalizeVersionName(String(device.latest_version || ''));
  if (!current || !latest) return false;
  const currentParts = current.split('.').map(Number);
  const latestParts = latest.split('.').map(Number);
  for (let i = 0; i < Math.max(currentParts.length, latestParts.length); i++) {
    const difference = (latestParts[i] || 0) - (currentParts[i] || 0);
    if (difference !== 0) return difference > 0;
  }
  return false;
}

// لا توجد حالة توقيع للرمز هنا: غير الصالح يعني ترخيصاً ملغى أو منتهي القيمة الزمنية.
function telemetryLicenseState(device, now) {
  const expires = Number(device.lic_exp);
  if (device.license_revoked) return 'revoked';
  if (Number.isFinite(expires) && expires > 0 && expires <= now) return 'expired';
  if (Number.isFinite(expires) && expires > 0 && expires <= now + 7 * 86400000) return 'expiring';
  return 'valid';
}

function telemetrySummary(devices, recentErrors, now) {
  const invalidLicenseIds = new Set();
  let online = 0;
  let stale = 0;
  let pendingUpdate = 0;
  let invalidTokens = 0;
  for (const device of devices) {
    if (device.status === 'online') online++;
    else stale++;
    if (device.pending_update) pendingUpdate++;
    if (device.invalid_license) {
      invalidTokens++;
      if (device.license_id) invalidLicenseIds.add(device.license_id);
    }
  }
  return {
    total_devices: devices.length,
    online,
    stale,
    pending_update: pendingUpdate,
    invalid_tokens: invalidTokens,
    invalid_licenses: invalidLicenseIds.size,
    errors_recent_24h: Number(recentErrors) || 0,
    generated_at: now,
  };
}

async function readAdminTelemetryDevices(now = Date.now()) {
  // لمّحات A–E اختيارية أثناء الترقية؛ غياب القارئ أو نتيجته يعني قائمة فارغة.
  const rows = typeof pgstore.listTelemetryDevices === 'function'
    ? await pgstore.listTelemetryDevices() : [];
  if (!Array.isArray(rows)) return [];
  return rows.map((device) => {
    const licenseState = telemetryLicenseState(device, now);
    return {
      license_id: String(device.license_id || ''),
      device_label: String(device.device_label || ''),
      masked_hash: String(device.masked_hash || '—'),
      plan: String(device.plan || 'basic'),
      app_version: String(device.app_version || ''),
      saned_version: String(device.saned_version || ''),
      last_seen: Number(device.last_seen) || null,
      status: deviceStatus(device.last_seen, now),
      pending_update: telemetryUpdatePending(device),
      latest_version: String(device.latest_version || ''),
      hooks_captured: !!device.hooks_captured,
      lic_exp: Number(device.lic_exp) || null,
      license_revoked: !!device.license_revoked,
      license_state: licenseState,
      license_expiring: licenseState === 'expiring',
      invalid_license: licenseState === 'revoked' || licenseState === 'expired',
      diagnostic_last_error: device.diagnostic_last_error ? {
        code: String(device.diagnostic_last_error.code || ''),
        ts: Number(device.diagnostic_last_error.ts) || null,
        detail: String(device.diagnostic_last_error.detail || ''),
      } : null,
    };
  });
}

// مصادقة موحّدة لسياسات الميزات: توقيف صالح زمنياً + جهاز مرتبط فعلاً + ترخيص فعّال.
async function authenticateRemoteFeatureDevice(token, deviceId) {
  let payload = null;
  try { payload = verifyToken(token, keys.publicKey); } catch {}
  if (!payload || typeof payload.sub !== 'string' || typeof payload.dev !== 'string'
      || !Number.isSafeInteger(payload.exp) || payload.exp <= Date.now()) {
    return { status: 401, error: 'bad token' };
  }
  const deviceHash = hashDevice(deviceId);
  if (deviceHash !== payload.dev) return { status: 403, error: 'device mismatch' };
  const lic = await pgstore.getLicenseById(payload.sub);
  if (!lic) return { status: 404, error: 'license not found' };
  if (lic.revoked) return { status: 403, error: 'revoked' };
  if (lic.expiresAt && lic.expiresAt < Date.now()) return { status: 403, error: 'expired' };
  if (!await pgstore.isDeviceBound(lic.id, deviceHash)) {
    return { status: 403, error: 'device not bound' };
  }
  return { lic, deviceHash };
}

async function remoteFeatureDeviceResponse(res, token, deviceId) {
  const auth = await authenticateRemoteFeatureDevice(token, deviceId);
  if (auth.error) return json(res, auth.status, { error: auth.error });
  const rows = await pgstore.remoteFeatureDirectives(auth.lic.id, auth.deviceHash);
  res.setHeader('Cache-Control', 'no-store');
  // الاستجابة للجهاز هي قاموس الميزات فقط: لا ids أو hashes أو أوامر إضافية.
  return json(res, 200, directivesFromRows(rows));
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
  if (route === 'GET /release/check') {
    // تحديث علني: لا مصادقة، ولا يقرأ هذا المسار التراخيص أو الرموز أو المفاتيح.
    const requestedVersion = normalizeVersionName(url.searchParams.get('version'));
    if (!requestedVersion) return json(res, 400, { valid: false, error: 'invalid version' });
    if (url.searchParams.get('package') !== RELEASE_PACKAGE) {
      return json(res, 400, { valid: false, error: 'unsupported package' });
    }
    const release = await pgstore.getReleaseConfig();
    res.setHeader('Cache-Control', 'public, max-age=300');
    return json(res, 200, publicRelease(release, requestedVersion));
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

  if (route === 'POST /telemetry/diagnostics') {
    const input = validateDiagnostics(await readBody(req, 16384));
    let payload = null;
    try { payload = verifyToken(input.token, keys.publicKey); } catch {}
    if (!payload || typeof payload.sub !== 'string' || typeof payload.dev !== 'string'
        || !Number.isSafeInteger(payload.exp) || payload.exp <= Date.now()) {
      return json(res, 401, { error: 'bad token' });
    }
    const deviceHash = hashDevice(input.deviceId);
    if (deviceHash !== payload.dev) {
      return json(res, 403, { error: 'device mismatch' });
    }
    const lic = await pgstore.getLicenseById(payload.sub);
    if (!lic || lic.revoked) return json(res, 403, { error: 'revoked' });
    if (lic.expiresAt && lic.expiresAt < Date.now()) {
      return json(res, 403, { error: 'expired' });
    }
    if (!await pgstore.isDeviceBound(lic.id, deviceHash)) {
      return json(res, 403, { error: 'device not bound' });
    }

    // إعادة التنظيف مع أسرار هذا الطلب تمنع وصولها حتى لو أرسلها عميل معدّل.
    const events = input.events.map(event => ({
      ...event,
      detail: cleanDetail(event.detail, [input.token, input.deviceId, deviceHash]),
    }));
    const inserted = await pgstore.recordDiagnostics(lic.id, deviceHash, events);
    await pgstore.updateLastSeen(lic.id, deviceHash);
    res.setHeader('Cache-Control', 'no-store');
    return json(res, 200, {
      ok: true, accepted: inserted, duplicates: events.length - inserted,
    });
  }

  if (route === 'POST /telemetry/heartbeat') {
    const input = validateHeartbeatBody(await readBody(req));
    const payload = verifyToken(input.token, keys.publicKey);
    if (!payload || typeof payload.sub !== 'string') {
      return json(res, 401, { error: 'bad token' });
    }
    const deviceHash = hashDevice(input.deviceId);
    if (deviceHash !== payload.dev) {
      return json(res, 403, { error: 'device mismatch' });
    }
    const signedLicExp = Number(payload.licExp || 0);
    if (!Number.isSafeInteger(signedLicExp) || signedLicExp < 0
        || signedLicExp !== input.licenseExp) {
      return json(res, 400, { error: 'license_exp mismatch' });
    }
    const lic = await pgstore.getLicenseById(payload.sub);
    if (!lic) return json(res, 404, { error: 'license not found' });
    if (lic.revoked) return json(res, 403, { error: 'revoked' });
    if (lic.expiresAt && lic.expiresAt < Date.now()) {
      return json(res, 403, { error: 'expired' });
    }
    await pgstore.upsertHeartbeat(lic.id, deviceHash, {
      appVersion: input.appVersion,
      sanedVersion: input.sanedVersion,
      licExp: signedLicExp,
      features: input.features,
      hooksCaptured: input.hooksCaptured,
    });
    return json(res, 200, {
      ok: true,
      plan: lic.plan,
      license_exp: lic.expiresAt || 0,
      features: Array.isArray(lic.features)
        ? lic.features.filter((feature) => typeof feature === 'string')
        : [],
    });
  }

  if (route === 'POST /telemetry/remote-features') {
    if ([...url.searchParams.keys()].length) {
      return json(res, 400, { error: 'query parameters are not allowed' });
    }
    const input = validateDeviceBody(await readBody(req, 20480));
    return remoteFeatureDeviceResponse(res, input.token, input.deviceId);
  }

  // القراءة الإدارية الشاملة تحتاج all=1 وBearer الإدارة. القراءة الأخرى
  // تستعمل Bearer التوكن الموقّع وترويسة X-Device-Id، ولا تقبل query أو bodies.
  if (route === 'GET /admin/remote-features' && !isAdminRequest(req)) {
    if ([...url.searchParams.keys()].length) {
      return json(res, 400, { error: 'query parameters are not allowed for device directives' });
    }
    const token = String(req.headers.authorization || '').startsWith('Bearer ')
      ? String(req.headers.authorization).slice(7) : '';
    const input = validateDeviceBody({
      device_id: String(req.headers['x-device-id'] || ''),
      token,
    });
    return remoteFeatureDeviceResponse(res, input.token, input.deviceId);
  }

  if (route === 'POST /telemetry/order') {
    const input = validateOrderTelemetry(await readBody(req, 8192));
    const payload = verifyToken(input.token, keys.publicKey);
    if (!payload || typeof payload.sub !== 'string') {
      return json(res, 401, { error: 'bad token' });
    }
    const deviceHash = hashDevice(input.device_id);
    if (deviceHash !== payload.dev) return json(res, 403, { error: 'device mismatch' });
    const lic = await pgstore.getLicenseById(payload.sub);
    if (!lic) return json(res, 404, { error: 'license not found' });
    if (lic.revoked) return json(res, 403, { error: 'revoked' });
    if (lic.expiresAt && lic.expiresAt < Date.now()) return json(res, 403, { error: 'expired' });
    // لا يُحفظ device_id الخام ولا التوكن؛ request_id_hash وحده يمثل الطلب.
    await pgstore.insertOrderTelemetry(lic.id, deviceHash, input);
    res.setHeader('Cache-Control', 'no-store');
    return json(res, 202, { ok: true });
  }

  if (url.pathname.startsWith('/admin')) {
    if (!isAdminRequest(req)) return json(res, 401, { error: 'unauthorized' });

    if (route === 'GET /admin/remote-features') {
      const keysInQuery = [...url.searchParams.keys()];
      if (keysInQuery.length !== 1 || keysInQuery[0] !== 'all'
          || url.searchParams.getAll('all').length !== 1
          || url.searchParams.get('all') !== '1') {
        return json(res, 400, { error: 'all=1 required for admin listing' });
      }
      res.setHeader('Cache-Control', 'no-store');
      return json(res, 200, await pgstore.listRemoteFeatureControls());
    }
    if (route === 'POST /admin/remote-features') {
      if ([...url.searchParams.keys()].length) {
        return json(res, 400, { error: 'query parameters are not allowed' });
      }
      const input = validateControlBody(await readBody(req, 8192));
      const lic = await pgstore.getLicenseById(input.licenseId);
      if (!lic) return json(res, 404, { error: 'license not found' });
      if (input.deviceHash
          && !await pgstore.isDeviceBound(input.licenseId, input.deviceHash)) {
        return json(res, 404, { error: 'device not bound to license' });
      }
      const saved = await pgstore.upsertRemoteFeatureControl(input);
      const maskedLicense = input.licenseId.slice(0, 8) + '…' + input.licenseId.slice(-4);
      const scope = input.deviceHash
        ? ';device=' + input.deviceHash.slice(0, 8) + '…' + input.deviceHash.slice(-4)
        : ';scope=global';
      await pgstore.logActivity('remote_feature', 'license=' + maskedLicense + scope
        + ';feature=' + input.feature + ';enabled=' + input.enabled);
      res.setHeader('Cache-Control', 'no-store');
      return json(res, 200, saved);
    }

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

    if (route === 'GET /admin/release') {
      res.setHeader('Cache-Control', 'no-store');
      return json(res, 200, await pgstore.getReleaseConfig());
    }
    if (route === 'POST /admin/release') {
      const input = await readBody(req);
      const result = validateReleaseUpdate(input, await pgstore.getReleaseConfig());
      if (!result.ok) return json(res, 400, { error: result.error });
      const release = await pgstore.saveReleaseConfig(result.release);
      await pgstore.logActivity('release_update',
        'package=' + RELEASE_PACKAGE + ';latest_code=' + release.latest_code
          + ';minimum_supported_code=' + release.minimum_supported_code);
      res.setHeader('Cache-Control', 'no-store');
      return json(res, 200, { ok: true, ...release });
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
    if (route === 'GET /admin/telemetry/devices') {
      res.setHeader('Cache-Control', 'no-store');
      return json(res, 200, await readAdminTelemetryDevices());
    }
    if (route === 'GET /admin/telemetry/summary') {
      res.setHeader('Cache-Control', 'no-store');
      const now = Date.now();
      const devices = await readAdminTelemetryDevices(now);
      const recentErrors = typeof pgstore.countRecentDiagnosticErrors === 'function'
        ? await pgstore.countRecentDiagnosticErrors(now - 86400000) : 0;
      return json(res, 200, telemetrySummary(devices, recentErrors, now));
    }
    if (route === 'GET /admin/order-telemetry/summary') {
      const licenseId = url.searchParams.get('license_id');
      const days = Math.min(90, Math.max(1, Math.trunc(Number(url.searchParams.get('days'))) || 7));
      res.setHeader('Cache-Control', 'no-store');
      return json(res, 200, await pgstore.orderTelemetrySummary(licenseId, days));
    }
    if (route === 'GET /admin/diagnostics') {
      res.setHeader('Cache-Control', 'no-store');
      return json(res, 200, await pgstore.recentDiagnostics(160));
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
