'use strict';
// طبقة تخزين Postgres (خارجية بالكامل) — بديل ملف JSON المحلي الذي يُمسح عند كل نشر.
// نفس واجهة دوال store.js الحالية، لكن كل عملية async عبر pg.
const { Pool } = require('pg');

let pool = null;

function init(connectionString) {
  pool = new Pool({
    connectionString,
    ssl: process.env.PGSSL === 'disable' ? false : { rejectUnauthorized: false },
    max: 5,
  });
  pool.on('error', (e) => console.error('[pg] pool error:', e.message));
  return pool;
}

function getPool() {
  return pool;
}

// ---- التراخيص ----
async function getLicenseByKey(key) {
  const { rows } = await pool.query('SELECT * FROM licenses WHERE key = $1', [key]);
  return rows[0] ? rowToLicense(rows[0]) : null;
}

async function getLicenseById(id) {
  const { rows } = await pool.query('SELECT * FROM licenses WHERE id = $1', [id]);
  return rows[0] ? rowToLicense(rows[0]) : null;
}

async function saveLicense(lic) {
  await pool.query(
    `INSERT INTO licenses (id, key, plan, features, max_devices, duration_days, created_at, expires_at, revoked, note)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
     ON CONFLICT (id) DO UPDATE SET
       key=EXCLUDED.key, plan=EXCLUDED.plan, features=EXCLUDED.features,
       max_devices=EXCLUDED.max_devices, duration_days=EXCLUDED.duration_days,
       created_at=EXCLUDED.created_at, expires_at=EXCLUDED.expires_at,
       revoked=EXCLUDED.revoked, note=EXCLUDED.note`,
    [lic.id, lic.key, lic.plan, JSON.stringify(lic.features || []), lic.maxDevices,
     lic.durationDays, lic.createdAt, lic.expiresAt, !!lic.revoked, lic.note || '']
  );
}

async function listLicenses() {
  const { rows } = await pool.query('SELECT * FROM licenses ORDER BY created_at DESC');
  return rows.map(rowToLicense);
}

async function setRevoked(id, revoked) {
  await pool.query('UPDATE licenses SET revoked = $1 WHERE id = $2', [!!revoked, id]);
}

async function deleteLicense(id) {
  await pool.query('DELETE FROM licenses WHERE id = $1', [id]);
}

// ---- التفعيلات ----
async function activations(licenseId) {
  const { rows } = await pool.query(
    'SELECT * FROM activations WHERE license_id = $1 ORDER BY activated_at ASC', [licenseId]);
  return rows.map(rowToActivation);
}

async function upsertActivation(licenseId, deviceHash, label) {
  const now = Date.now();
  await pool.query(
    `INSERT INTO activations (license_id, device_hash, device_label, activated_at, last_seen)
     VALUES ($1,$2,$3,$4,$5)
     ON CONFLICT (license_id, device_hash) DO UPDATE SET
       device_label=EXCLUDED.device_label, last_seen=EXCLUDED.last_seen`,
    [licenseId, deviceHash, String(label || '').slice(0, 120), now, now]
  );
}

async function removeActivation(licenseId, deviceHash) {
  await pool.query('DELETE FROM activations WHERE license_id = $1 AND device_hash = $2',
    [licenseId, deviceHash]);
}

async function updateLastSeen(licenseId, deviceHash) {
  await pool.query('UPDATE activations SET last_seen = $1 WHERE license_id = $2 AND device_hash = $3',
    [Date.now(), licenseId, deviceHash]);
}

async function countActivations() {
  const { rows } = await pool.query('SELECT COUNT(*)::int AS c FROM activations');
  return rows[0].c;
}

// ---- السجل ----
async function logActivity(kind, detail) {
  try {
    await pool.query('INSERT INTO activity_log (ts, kind, detail) VALUES ($1,$2,$3)',
      [Date.now(), kind, String(detail || '').slice(0, 200)]);
  } catch (e) { console.error('[pg] logActivity:', e.message); }
}

async function recentLog(limit = 100) {
  const { rows } = await pool.query(
    'SELECT ts, kind, detail FROM activity_log ORDER BY ts DESC LIMIT $1', [Number(limit) || 100]);
  return rows;
}

// ---- تحويل الصفوف ----
function rowToLicense(r) {
  return {
    id: r.id, key: r.key, plan: r.plan,
    features: Array.isArray(r.features) ? r.features : (r.features || []),
    maxDevices: r.max_devices, durationDays: r.duration_days,
    createdAt: Number(r.created_at), expiresAt: r.expires_at != null ? Number(r.expires_at) : null,
    revoked: !!r.revoked, note: r.note || '',
  };
}

function rowToActivation(r) {
  return {
    license_id: r.license_id, device_hash: r.device_hash, device_label: r.device_label || '',
    activated_at: Number(r.activated_at), last_seen: Number(r.last_seen),
  };
}

module.exports = {
  init, getPool,
  getLicenseByKey, getLicenseById, saveLicense, listLicenses, setRevoked, deleteLicense,
  activations, upsertActivation, removeActivation, updateLastSeen, countActivations,
  logActivity, recentLog, rowToLicense, rowToActivation,
};
