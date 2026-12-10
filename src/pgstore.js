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

// ---- الإعدادات العامة ----
async function getSetting(key) {
  const { rows } = await pool.query('SELECT value FROM settings WHERE key = $1', [key]);
  return rows[0] ? rows[0].value : null;
}

async function setSetting(key, value) {
  await pool.query(
    `INSERT INTO settings (key, value) VALUES ($1, $2)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
    [key, String(value)]
  );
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

// تحديث جزئي للحقول المسموح بها فقط، مع إبقاء بقية أعمدة الترخيص دون تغيير.
async function updateLicense(id, patch) {
  const columns = {
    note: 'note',
    plan: 'plan',
    durationDays: 'duration_days',
    expiresAt: 'expires_at',
    maxDevices: 'max_devices',
  };
  const assignments = [];
  const values = [];
  for (const [field, column] of Object.entries(columns)) {
    if (!Object.hasOwn(patch, field)) continue;
    values.push(patch[field]);
    assignments.push(`${column} = $${values.length}`);
  }
  if (!assignments.length) return getLicenseById(id);

  values.push(id);
  const { rows } = await pool.query(
    `UPDATE licenses SET ${assignments.join(', ')} WHERE id = $${values.length} RETURNING *`,
    values
  );
  return rows[0] ? rowToLicense(rows[0]) : null;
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

// قائمة كاملة للتفعيلات خاصة بالنسخ الاحتياطي، بلا استدعاء متكرر لكل ترخيص.
async function listActivations() {
  const { rows } = await pool.query(
    'SELECT * FROM activations ORDER BY license_id ASC, activated_at ASC');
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

// كل الأجهزة في استعلام واحد؛ لا يُعاد مفتاح الترخيص الكامل ضمن قائمة الأجهزة.
async function listDevices() {
  const { rows } = await pool.query(
    `SELECT a.license_id, a.device_hash, a.device_label, a.activated_at, a.last_seen,
            l.key AS license_key, l.plan
     FROM activations a
     JOIN licenses l ON l.id = a.license_id
     ORDER BY a.last_seen DESC, a.activated_at DESC`
  );
  return rows.map(rowToDevice);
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

// استعادة جزئية ذرّية: إدخال الناقص فقط، مع منع التحديث والحذف حتى عند تعارض المفتاح.
// وسيط db اختياري للاختبار بمحاكي قاعدة البيانات؛ التشغيل الفعلي يستخدم Pool الحالي.
async function restoreBackup(backup, options = {}, db = pool) {
  if (!db) throw new Error('قاعدة البيانات غير مهيّأة');
  const client = typeof db.connect === 'function' ? await db.connect() : db;
  const shouldRelease = client !== db;
  const restoreMissing = options.restore_missing !== false;
  const importActivityLog = options.import_activity_log === true;
  const summary = {
    imported: { licenses: 0, activations: 0, activity_log: 0 },
    skipped: { licenses: 0, activations: 0, activity_log: 0 },
    behavior: {
      restore_missing: restoreMissing,
      restore_on_conflict: 'skip',
      delete_missing: false,
      import_activity_log: importActivityLog,
    },
  };

  try {
    await client.query('BEGIN');

    if (restoreMissing) {
      for (const lic of backup.licenses) {
        const result = await client.query(
          `INSERT INTO licenses
             (id, key, plan, features, max_devices, duration_days, created_at, expires_at, revoked, note)
           SELECT $1,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,$10
           ON CONFLICT DO NOTHING RETURNING id`,
          [lic.id, lic.key, lic.plan, JSON.stringify(lic.features), lic.maxDevices,
            lic.durationDays, lic.createdAt, lic.expiresAt, lic.revoked, lic.note]
        );
        if (result.rows.length) summary.imported.licenses++;
        else summary.skipped.licenses++;
      }

      for (const activation of backup.activations) {
        // EXISTS يتخطى التفعيل اليتيم بدل إسقاط المعاملة كلها بخطأ مفتاح أجنبي.
        const result = await client.query(
          `INSERT INTO activations
             (license_id, device_hash, device_label, activated_at, last_seen)
           SELECT $1,$2,$3,$4,$5
           WHERE EXISTS (SELECT 1 FROM licenses WHERE id = $1)
           ON CONFLICT DO NOTHING RETURNING license_id`,
          [activation.license_id, activation.device_hash, activation.device_label,
            activation.activated_at, activation.last_seen]
        );
        if (result.rows.length) summary.imported.activations++;
        else summary.skipped.activations++;
      }
    } else {
      summary.skipped.licenses = backup.licenses.length;
      summary.skipped.activations = backup.activations.length;
    }

    if (importActivityLog) {
      // المفتاح المنطقي للسجل هو وقته ونوعه وتفاصيله؛ لا نستورد BIGSERIAL أو نغيّره.
      const seen = new Set();
      const uniqueEntries = [];
      for (const entry of backup.activity_log) {
        const uniqueId = JSON.stringify([entry.ts, entry.kind, entry.detail]);
        if (seen.has(uniqueId)) continue;
        seen.add(uniqueId);
        uniqueEntries.push(entry);
      }
      summary.skipped.activity_log = backup.activity_log.length - uniqueEntries.length;

      if (uniqueEntries.length) {
        // القفل قصير داخل المعاملة ويمنع كاتبَي استعادة متزامنين من تكرار السجل نفسه.
        await client.query('LOCK TABLE activity_log IN SHARE ROW EXCLUSIVE MODE');
        const result = await client.query(
          `INSERT INTO activity_log (ts, kind, detail)
           SELECT entry.ts, entry.kind, entry.detail
           FROM unnest($1::bigint[], $2::text[], $3::text[]) AS entry(ts, kind, detail)
           WHERE NOT EXISTS (
             SELECT 1 FROM activity_log existing
             WHERE existing.ts = entry.ts
               AND existing.kind = entry.kind
               AND existing.detail = entry.detail
           )
           RETURNING id`,
          [uniqueEntries.map((entry) => entry.ts), uniqueEntries.map((entry) => entry.kind),
            uniqueEntries.map((entry) => entry.detail)]
        );
        summary.imported.activity_log = result.rows.length;
        summary.skipped.activity_log += uniqueEntries.length - result.rows.length;
      }
    } else {
      summary.skipped.activity_log = backup.activity_log.length;
    }

    await client.query('COMMIT');
    return summary;
  } catch (error) {
    try { await client.query('ROLLBACK'); } catch {}
    throw error;
  } finally {
    if (shouldRelease) client.release();
  }
}

// ملخص نشاط مجمّع داخل PostgreSQL، بلا تحميل صفوف السجل إلى Node.
async function activitySummary(days = 7) {
  const n = Math.min(30, Math.max(1, Math.trunc(Number(days)) || 7));
  const { rows } = await pool.query(`
    WITH bounds AS (
      SELECT ((current_timestamp AT TIME ZONE 'UTC')::date
        - (($1::int - 1) * INTERVAL '1 day')) AS start_day
    ), range_days AS (
      SELECT generate_series(
        start_day, (current_timestamp AT TIME ZONE 'UTC')::date, INTERVAL '1 day'
      )::date AS day FROM bounds
    ), scoped AS (
      SELECT a.ts, a.kind
      FROM activity_log a CROSS JOIN bounds b
      WHERE a.ts >= (EXTRACT(EPOCH FROM b.start_day AT TIME ZONE 'UTC') * 1000)::bigint
    ), per_day AS (
      SELECT (to_timestamp(ts / 1000.0) AT TIME ZONE 'UTC')::date AS day,
        COUNT(*)::int AS total
      FROM scoped GROUP BY 1
    ), per_kind AS (
      SELECT kind, COUNT(*)::int AS total FROM scoped GROUP BY kind
    )
    SELECT
      COALESCE((
        SELECT json_agg(json_build_object(
          'date', to_char(rd.day, 'YYYY-MM-DD'), 'total', COALESCE(pd.total, 0)
        ) ORDER BY rd.day)
        FROM range_days rd LEFT JOIN per_day pd ON pd.day = rd.day
      ), '[]'::json) AS by_day,
      COALESCE((
        SELECT json_agg(json_build_object('kind', kind, 'total', total) ORDER BY total DESC, kind)
        FROM per_kind
      ), '[]'::json) AS by_kind,
      (SELECT COUNT(*)::int FROM scoped) AS total,
      (SELECT COUNT(*)::int FROM scoped
        WHERE ts >= (EXTRACT(EPOCH FROM current_timestamp - INTERVAL '24 hours') * 1000)::bigint
      ) AS last_24h,
      (SELECT MAX(ts) FROM activity_log) AS latest_ts
  `, [n]);
  const r = rows[0];
  return {
    days: n,
    by_day: Array.isArray(r.by_day) ? r.by_day : [],
    by_kind: Array.isArray(r.by_kind) ? r.by_kind : [],
    total: Number(r.total) || 0,
    last_24h: Number(r.last_24h) || 0,
    latest_ts: r.latest_ts == null ? null : Number(r.latest_ts),
  };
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

function maskLicenseKey(key) {
  const value = String(key || '');
  if (!value) return '';
  if (value.length <= 12) return value.slice(0, Math.min(4, value.length)) + '…';
  return value.slice(0, 8) + '…' + value.slice(-4);
}

function rowToDevice(r) {
  return {
    license_id: r.license_id,
    device_hash: r.device_hash,
    label: r.device_label || '',
    device_label: r.device_label || '', // توافق مع الواجهة واستجابة activations الحالية.
    activated_at: Number(r.activated_at),
    last_seen: Number(r.last_seen),
    license_key_masked: maskLicenseKey(r.license_key),
    plan: r.plan,
  };
}

module.exports = {
  init, getPool,
  getSetting, setSetting,
  getLicenseByKey, getLicenseById, saveLicense, updateLicense, listLicenses, setRevoked, deleteLicense,
  activations, listActivations, upsertActivation, removeActivation, updateLastSeen,
  countActivations, listDevices,
  logActivity, recentLog, restoreBackup, activitySummary, rowToLicense, rowToActivation, rowToDevice,
};
