'use strict';
// طبقة تخزين Postgres (خارجية بالكامل) — بديل ملف JSON المحلي الذي يُمسح عند كل نشر.
// نفس واجهة دوال store.js الحالية، لكن كل عملية async عبر pg.
const { Pool } = require('pg');
const { PACKAGE_NAME, DEFAULT_RELEASE, sanitizeRelease } = require('./release');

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

// ---- إعداد تحديث الرفيق العام ----
async function getReleaseConfig() {
  const { rows } = await pool.query('SELECT * FROM release_config WHERE id = $1', [PACKAGE_NAME]);
  return rows[0] ? sanitizeRelease(rows[0]) : { ...DEFAULT_RELEASE };
}

async function saveReleaseConfig(release) {
  const value = sanitizeRelease(release);
  await pool.query(
    `INSERT INTO release_config
       (id, latest_version, latest_code, required, minimum_supported_code,
        release_notes_ar, download_url, updated_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
     ON CONFLICT (id) DO UPDATE SET
       latest_version=EXCLUDED.latest_version,
       latest_code=EXCLUDED.latest_code,
       required=EXCLUDED.required,
       minimum_supported_code=EXCLUDED.minimum_supported_code,
       release_notes_ar=EXCLUDED.release_notes_ar,
       download_url=EXCLUDED.download_url,
       updated_at=EXCLUDED.updated_at`,
    [PACKAGE_NAME, value.latest_version, value.latest_code, value.required,
     value.minimum_supported_code, value.release_notes_ar, value.download_url, value.updated_at]
  );
  return value;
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

// ---- تشخيصات الجهاز ----
// لا يُحفظ device_id الخام ولا التوكن؛ الربط يُثبت من صف التفعيل نفسه.
async function isDeviceBound(licenseId, deviceHash, db = pool) {
  if (!db) throw new Error('قاعدة البيانات غير مهيّأة');
  const { rows } = await db.query(
    'SELECT EXISTS (SELECT 1 FROM activations WHERE license_id = $1 AND device_hash = $2) AS bound',
    [licenseId, deviceHash]
  );
  return rows[0] && rows[0].bound === true;
}

// ---- سياسات الميزات البعيدة (الحزمة E) ----
// db قابل للحقن في الاختبارات؛ كل قيم الهدف والحالة تمر كمعاملات مرتبطة.
async function upsertRemoteFeatureControl(control, db = pool) {
  if (!db) throw new Error('قاعدة البيانات غير مهيّأة');
  const { randomUUID } = require('node:crypto');
  const now = Date.now();
  const { rows } = await db.query(
    `INSERT INTO remote_feature_controls
       (id, license_id, device_hash, feature, enabled, updated_at)
     VALUES ($1,$2,$3,$4,$5,$6)
     ON CONFLICT (license_id, feature, COALESCE(device_hash, '')) DO UPDATE SET
       enabled = EXCLUDED.enabled,
       updated_at = EXCLUDED.updated_at
     RETURNING id, license_id, device_hash, feature, enabled, updated_at`,
    [randomUUID(), control.licenseId, control.deviceHash, control.feature,
      control.enabled, now]
  );
  return rows[0] ? rowToRemoteFeatureControl(rows[0]) : null;
}

async function remoteFeatureDirectives(licenseId, deviceHash, db = pool) {
  if (!db) throw new Error('قاعدة البيانات غير مهيّأة');
  const { rows } = await db.query(
    `SELECT id, license_id, device_hash, feature, enabled, updated_at
     FROM remote_feature_controls
     WHERE license_id = $1 AND (device_hash IS NULL OR device_hash = $2)
     ORDER BY updated_at ASC, id ASC`,
    [licenseId, deviceHash]
  );
  return rows.map(rowToRemoteFeatureControl);
}

async function listRemoteFeatureControls(db = pool) {
  if (!db) throw new Error('قاعدة البيانات غير مهيّأة');
  const { rows } = await db.query(
    `SELECT id, license_id, device_hash, feature, enabled, updated_at
     FROM remote_feature_controls
     ORDER BY license_id ASC, feature ASC, device_hash NULLS FIRST`
  );
  return rows.map(rowToRemoteFeatureControl);
}

// إدخال الحزمة في عملية SQL واحدة؛ القيد الفريد يمنع التكرار حتى مع الطلبات المتزامنة.
async function recordDiagnostics(licenseId, deviceHash, events, db = pool) {
  if (!db) throw new Error('قاعدة البيانات غير مهيّأة');
  if (!Array.isArray(events) || events.length === 0) return 0;
  const result = await db.query(
    `INSERT INTO device_diagnostics (license_id, device_hash, ts, type, code, detail)
     SELECT $1, $2, entry.ts, entry.type, entry.code, entry.detail
     FROM unnest($3::bigint[], $4::text[], $5::text[], $6::text[])
       AS entry(ts, type, code, detail)
     WHERE EXISTS (
       SELECT 1 FROM activations
       WHERE license_id = $1 AND device_hash = $2
     )
     ON CONFLICT DO NOTHING
     RETURNING id`,
    [
      licenseId, deviceHash,
      events.map(e => e.at), events.map(e => e.type),
      events.map(e => e.code), events.map(e => e.detail),
    ]
  );
  return result.rows.length;
}

async function recentDiagnostics(limit = 160, db = pool) {
  if (!db) throw new Error('قاعدة البيانات غير مهيّأة');
  const safeLimit = Math.min(160, Math.max(1, Math.trunc(Number(limit)) || 160));
  const { rows } = await db.query(
    `SELECT ts, type, code, detail, device_hash, license_id
     FROM device_diagnostics ORDER BY ts DESC, id DESC LIMIT $1`,
    [safeLimit]
  );
  return rows.map(row => ({
    ts: Number(row.ts), type: row.type, code: row.code,
    detail: row.detail || '', device_hash: row.device_hash,
    license_id: row.license_id,
  }));
}

async function countActivations() {
  const { rows } = await pool.query('SELECT COUNT(*)::int AS c FROM activations');
  return rows[0].c;
}

// كل الأجهزة في استعلام واحد؛ لا يُعاد مفتاح الترخيص الكامل ضمن قائمة الأجهزة.
async function listDevices() {
  const { rows } = await pool.query(
    `SELECT a.license_id, a.device_hash, a.device_label, a.activated_at, a.last_seen,
            l.key AS license_key, l.plan,
            (SELECT d.code FROM device_diagnostics d
             WHERE d.license_id = a.license_id AND d.device_hash = a.device_hash
               AND d.type = 'error' ORDER BY d.ts DESC, d.id DESC LIMIT 1) AS last_error_code,
            (SELECT d.detail FROM device_diagnostics d
             WHERE d.license_id = a.license_id AND d.device_hash = a.device_hash
               AND d.type = 'error' ORDER BY d.ts DESC, d.id DESC LIMIT 1) AS last_error,
            (SELECT d.ts FROM device_diagnostics d
             WHERE d.license_id = a.license_id AND d.device_hash = a.device_hash
               AND d.type = 'error' ORDER BY d.ts DESC, d.id DESC LIMIT 1) AS last_error_at
     FROM activations a
     JOIN licenses l ON l.id = a.license_id
     ORDER BY a.last_seen DESC, a.activated_at DESC`
  );
  return rows.map(rowToDevice);
}

// ---- نبضات الأجهزة (الحزمة A؛ قراءة العرض الموحّد تُضاف في الحزمة F) ----
async function getDeviceTelemetry(licenseId, deviceHash) {
  const { rows } = await pool.query(
    `SELECT license_id, device_hash, last_seen, app_version, saned_version,
            lic_exp, features, hooks_captured
     FROM device_telemetry
     WHERE license_id = $1 AND device_hash = $2`,
    [licenseId, deviceHash]
  );
  return rows[0] ? rowToDeviceTelemetry(rows[0]) : null;
}

// يستقبل فقط القيم التي انتقاها مسار heartbeat بعد التحقق؛ لا ينتشر أي كائن عميل في SQL.
async function upsertHeartbeat(licenseId, deviceHash, heartbeat) {
  const now = Date.now();
  const features = heartbeat.features && typeof heartbeat.features === 'object'
    ? {
      accept: heartbeat.features.accept === true,
      reject: heartbeat.features.reject === true,
      menu: heartbeat.features.menu === true,
      spoof: heartbeat.features.spoof === true,
    }
    : { accept: false, reject: false, menu: false, spoof: false };
  const { rows } = await pool.query(
    `INSERT INTO device_telemetry
       (license_id, device_hash, last_seen, app_version, saned_version,
        lic_exp, features, hooks_captured)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)
     ON CONFLICT (license_id, device_hash) DO UPDATE SET
       last_seen = EXCLUDED.last_seen,
       app_version = EXCLUDED.app_version,
       saned_version = EXCLUDED.saned_version,
       lic_exp = EXCLUDED.lic_exp,
       features = EXCLUDED.features,
       hooks_captured = EXCLUDED.hooks_captured
     RETURNING license_id, device_hash, last_seen, app_version, saned_version,
               lic_exp, features, hooks_captured`,
    [licenseId, deviceHash, now, String(heartbeat.appVersion || '').slice(0, 64),
      String(heartbeat.sanedVersion || '').slice(0, 64), Number(heartbeat.licExp) || 0,
      JSON.stringify(features), heartbeat.hooksCaptured === true]
  );
  return rows[0] ? rowToDeviceTelemetry(rows[0]) : null;
}

async function listDeviceTelemetry() {
  const { rows } = await pool.query(
    `SELECT license_id, device_hash, last_seen, app_version, saned_version,
            lic_exp, features, hooks_captured
     FROM device_telemetry
     ORDER BY last_seen DESC, license_id ASC, device_hash ASC`
  );
  return rows.map(rowToDeviceTelemetry);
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

// ---- قراءات التلغرافي الموحّدة (قراءة فقط) ----
// يفحص الأعمدة الموجودة حتى يبقى مسار الإدارة صالحاً قبل ترحيل telemetry وبعده.
async function telemetrySchema() {
  const { rows } = await pool.query(
    `SELECT table_name, column_name
     FROM information_schema.columns
     WHERE table_schema = current_schema()
       AND table_name = ANY($1::text[])`,
    [['device_telemetry', 'device_diagnostics', 'diagnostic_events', 'diagnostics', 'release_config']]
  );
  const tables = {
    device_telemetry: new Set(), device_diagnostics: new Set(),
    diagnostic_events: new Set(), diagnostics: new Set(), release_config: new Set(),
  };
  for (const row of rows) {
    if (tables[row.table_name]) tables[row.table_name].add(row.column_name);
  }
  return tables;
}

function telemetryVersionExpression(columns, name) {
  return columns.has(name) ? `COALESCE(t.${name}, '')` : `''`;
}

function telemetryUpdateExpression(columns) {
  if (columns.has('pending_update')) return 'COALESCE(t.pending_update, FALSE)';
  const target = columns.has('latest_version') ? 't.latest_version'
    : columns.has('target_version') ? 't.target_version' : null;
  if (target && columns.has('app_version')) {
    return `(NULLIF(${target}, '') IS NOT NULL
      AND NULLIF(t.app_version, '') IS DISTINCT FROM NULLIF(${target}, ''))`;
  }
  return 'FALSE';
}

// يرد التفعيل مع بيانات آخر نبضة وآخر تشخيص، ولا يقرأ مفتاح الترخيص مطلقاً.
async function listTelemetryDevices() {
  const schema = await telemetrySchema();
  const telemetry = schema.device_telemetry;
  const hasTelemetry = telemetry.has('device_hash');
  const diagnosticsName = schema.device_diagnostics.has('device_hash') ? 'device_diagnostics'
    : schema.diagnostic_events.has('device_hash') ? 'diagnostic_events'
    : schema.diagnostics.has('device_hash') ? 'diagnostics' : null;
  const diagnostics = diagnosticsName ? schema[diagnosticsName] : new Set();
  const timeColumn = diagnostics.has('ts') ? 'ts'
    : diagnostics.has('created_at') ? 'created_at'
      : diagnostics.has('time') ? 'time' : null;

  const telemetryJoin = hasTelemetry ? `LEFT JOIN device_telemetry t ON t.device_hash = a.device_hash
    ${telemetry.has('license_id') ? 'AND t.license_id = a.license_id' : ''}` : '';
  const appVersion = hasTelemetry ? telemetryVersionExpression(telemetry, 'app_version') : `''`;
  const sanedVersion = hasTelemetry ? telemetryVersionExpression(telemetry, 'saned_version') : `''`;
  const lastSeen = hasTelemetry && telemetry.has('last_seen')
    ? 'GREATEST(a.last_seen, COALESCE(t.last_seen, 0))' : 'a.last_seen';
  const pendingUpdate = hasTelemetry ? telemetryUpdateExpression(telemetry) : 'FALSE';
  const hooksCaptured = hasTelemetry && telemetry.has('hooks_captured')
    ? 'COALESCE(t.hooks_captured, FALSE)' : 'FALSE';
  // إعداد D عام وغير حساس؛ غيابه قبل الترحيل لا يمنع قراءة النبضات.
  const latestVersion = schema.release_config.has('latest_version')
    ? `(SELECT latest_version FROM release_config WHERE id = 'net.jahez.lsposed' LIMIT 1)` : `''`;

  let diagnosticJoin = '';
  let diagnosticSelect = `NULL AS diagnostic_code, NULL AS diagnostic_ts, NULL AS diagnostic_detail`;
  if (diagnosticsName && timeColumn && diagnostics.has('code')) {
    const detail = diagnostics.has('detail') ? 'd.detail'
      : diagnostics.has('message') ? 'd.message' : `''`;
    diagnosticSelect = `diag.code AS diagnostic_code, diag.ts AS diagnostic_ts,
      diag.detail AS diagnostic_detail`;
    diagnosticJoin = `LEFT JOIN LATERAL (
      SELECT d.code, d.${timeColumn} AS ts, ${detail} AS detail
      FROM ${diagnosticsName} d
      WHERE d.device_hash = a.device_hash
        ${diagnostics.has('license_id') ? 'AND d.license_id = a.license_id' : ''}
      ${diagnostics.has('type') ? "AND d.type = 'error'" : ''}
      ORDER BY d.${timeColumn} DESC${diagnostics.has('id') ? ', d.id DESC' : ''}
      LIMIT 1
    ) diag ON TRUE`;
  }

  const { rows } = await pool.query(
    `SELECT a.license_id, a.device_hash, a.device_label,
            ${lastSeen} AS last_seen,
            l.plan, l.expires_at, l.revoked,
            ${appVersion} AS app_version,
            ${sanedVersion} AS saned_version,
            ${pendingUpdate} AS pending_update,
            ${hooksCaptured} AS hooks_captured,
            ${latestVersion} AS latest_version,
            ${diagnosticSelect}
     FROM activations a
     JOIN licenses l ON l.id = a.license_id
     ${telemetryJoin}
     ${diagnosticJoin}
     ORDER BY ${lastSeen} DESC, a.activated_at DESC`
  );

  return rows.map((row) => ({
    license_id: row.license_id,
    device_label: row.device_label || '',
    masked_hash: maskTelemetryHash(row.device_hash),
    plan: row.plan || 'basic',
    app_version: String(row.app_version || ''),
    saned_version: String(row.saned_version || ''),
    last_seen: Number(row.last_seen) || null,
    lic_exp: row.expires_at == null ? null : Number(row.expires_at),
    license_revoked: !!row.revoked,
    pending_update: !!row.pending_update,
    hooks_captured: !!row.hooks_captured,
    latest_version: String(row.latest_version || ''),
    diagnostic_last_error: row.diagnostic_ts == null ? null : {
      code: String(row.diagnostic_code || ''),
      ts: Number(row.diagnostic_ts) || null,
      detail: String(row.diagnostic_detail || ''),
    },
  }));
}

// عدد أحداث التشخيص الحقيقية خلال 24 ساعة؛ غياب الجدول يعني صفراً وليس خطأ إدارة.
async function countRecentDiagnosticErrors(since) {
  const schema = await telemetrySchema();
  const name = schema.device_diagnostics.has('device_hash') ? 'device_diagnostics'
    : schema.diagnostic_events.has('device_hash') ? 'diagnostic_events'
    : schema.diagnostics.has('device_hash') ? 'diagnostics' : null;
  if (!name) return 0;
  const columns = schema[name];
  const timeColumn = columns.has('ts') ? 'ts'
    : columns.has('created_at') ? 'created_at'
      : columns.has('time') ? 'time' : null;
  if (!timeColumn) return 0;
  let severityFilter = '';
  if (columns.has('severity')) severityFilter = `AND COALESCE(severity, 'error') = 'error'`;
  else if (columns.has('level')) severityFilter = `AND COALESCE(level, 'error') = 'error'`;
  else if (columns.has('type')) severityFilter = `AND type = 'error'`;
  const { rows } = await pool.query(
    `SELECT COUNT(*)::int AS count FROM ${name}
     WHERE ${timeColumn} >= $1 ${severityFilter}`,
    [Number(since) || 0]
  );
  return Number(rows[0] && rows[0].count) || 0;
}

function maskTelemetryHash(hash) {
  const value = String(hash || '');
  if (!value) return '—';
  if (value.length <= 12) return value.slice(0, Math.min(4, value.length)) + '…';
  return value.slice(0, 8) + '…' + value.slice(-4);
}

// ---- قياس قرارات الطلبات (بيانات مجهّلة فقط) ----
async function insertOrderTelemetry(licenseId, deviceHash, telemetry, db = pool) {
  if (!db) throw new Error('قاعدة البيانات غير مهيّأة');
  await db.query(
    `INSERT INTO order_telemetry
       (license_id, device_hash, ts, direction, request_id_hash, http_code,
        filter_reason, delivery_price, trip_km, pickup_km)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [licenseId, deviceHash, Date.now(), telemetry.direction, telemetry.request_id_hash,
      telemetry.http_code, telemetry.filter_reason, telemetry.delivery_price,
      telemetry.trip_km, telemetry.pickup_km]
  );
}

// ملخص تجميعي فقط: لا يعيد request_id_hash أو device_hash أو التوكن/معرّف الجهاز.
// licenseId اختياري؛ null يعني كل التراخيص لعرض الإدارة العام.
async function orderTelemetrySummary(licenseId = null, days = 7, db = pool) {
  if (!db) throw new Error('قاعدة البيانات غير مهيّأة');
  const n = Math.min(90, Math.max(1, Math.trunc(Number(days)) || 7));
  const scopedLicense = licenseId == null || licenseId === '' ? null : String(licenseId).slice(0, 128);
  const { rows } = await db.query(`
    WITH bounds AS (
      SELECT ((current_timestamp AT TIME ZONE 'UTC')::date
        - (($1::int - 1) * INTERVAL '1 day')) AS start_day
    ), range_days AS (
      SELECT generate_series(
        start_day, (current_timestamp AT TIME ZONE 'UTC')::date, INTERVAL '1 day'
      )::date AS day FROM bounds
    ), scoped AS (
      SELECT ot.ts, ot.direction, ot.http_code, ot.filter_reason,
             ot.delivery_price, ot.trip_km, ot.pickup_km
      FROM order_telemetry ot CROSS JOIN bounds b
      WHERE ot.ts >= (EXTRACT(EPOCH FROM b.start_day AT TIME ZONE 'UTC') * 1000)::bigint
        AND ($2::text IS NULL OR ot.license_id = $2)
    ), per_day AS (
      SELECT (to_timestamp(ts / 1000.0) AT TIME ZONE 'UTC')::date AS day,
        COUNT(*)::int AS total
      FROM scoped GROUP BY 1
    ), per_direction AS (
      SELECT direction, COUNT(*)::int AS total FROM scoped GROUP BY direction
    ), per_reason AS (
      SELECT direction, COALESCE(filter_reason, 'unspecified') AS filter_reason,
        COUNT(*)::int AS total
      FROM scoped GROUP BY direction, 2
    ), per_http AS (
      SELECT direction, http_code, COUNT(*)::int AS total FROM scoped
      WHERE http_code IS NOT NULL GROUP BY direction, http_code
    )
    SELECT
      COALESCE((
        SELECT json_agg(json_build_object(
          'date', to_char(rd.day, 'YYYY-MM-DD'), 'total', COALESCE(pd.total, 0)
        ) ORDER BY rd.day)
        FROM range_days rd LEFT JOIN per_day pd ON pd.day = rd.day
      ), '[]'::json) AS by_day,
      COALESCE((
        SELECT json_agg(json_build_object('direction', direction, 'total', total)
          ORDER BY direction) FROM per_direction
      ), '[]'::json) AS by_direction,
      COALESCE((
        SELECT json_agg(json_build_object('direction', direction,
          'filter_reason', filter_reason, 'total', total)
          ORDER BY total DESC, direction, filter_reason) FROM per_reason
      ), '[]'::json) AS by_reason,
      COALESCE((
        SELECT json_agg(json_build_object('direction', direction,
          'http_code', http_code, 'total', total)
          ORDER BY total DESC, direction, http_code) FROM per_http
      ), '[]'::json) AS by_http_code,
      (SELECT COUNT(*)::int FROM scoped) AS total,
      (SELECT COUNT(*)::int FROM scoped
        WHERE ts >= (EXTRACT(EPOCH FROM current_timestamp - INTERVAL '24 hours') * 1000)::bigint
      ) AS last_24h,
      (SELECT MAX(ts) FROM scoped) AS latest_ts,
      (SELECT AVG(delivery_price) FROM scoped) AS avg_delivery_price,
      (SELECT AVG(trip_km) FROM scoped) AS avg_trip_km,
      (SELECT AVG(pickup_km) FROM scoped) AS avg_pickup_km
  `, [n, scopedLicense]);
  const r = rows[0] || {};
  const average = value => value == null ? null : Number(value);
  return {
    license_id: scopedLicense,
    days: n,
    by_day: Array.isArray(r.by_day) ? r.by_day : [],
    by_direction: Array.isArray(r.by_direction) ? r.by_direction : [],
    by_reason: Array.isArray(r.by_reason) ? r.by_reason : [],
    by_http_code: Array.isArray(r.by_http_code) ? r.by_http_code : [],
    total: Number(r.total) || 0,
    last_24h: Number(r.last_24h) || 0,
    latest_ts: r.latest_ts == null ? null : Number(r.latest_ts),
    avg_delivery_price: average(r.avg_delivery_price),
    avg_trip_km: average(r.avg_trip_km),
    avg_pickup_km: average(r.avg_pickup_km),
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

function rowToRemoteFeatureControl(r) {
  return {
    id: r.id,
    license_id: r.license_id,
    device_hash: r.device_hash == null ? null : r.device_hash,
    feature: r.feature,
    enabled: r.enabled === true,
    updated_at: Number(r.updated_at),
  };
}

function rowToDeviceTelemetry(r) {
  return {
    license_id: r.license_id,
    device_hash: r.device_hash,
    last_seen: Number(r.last_seen),
    app_version: r.app_version || '',
    saned_version: r.saned_version || '',
    lic_exp: Number(r.lic_exp) || 0,
    features: r.features && typeof r.features === 'object' && !Array.isArray(r.features)
      ? r.features
      : {},
    hooks_captured: !!r.hooks_captured,
  };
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
    lastErrorCode: r.last_error_code || null,
    lastError: r.last_error == null ? null : r.last_error,
    lastErrorAt: r.last_error_at == null ? null : Number(r.last_error_at),
  };
}

module.exports = {
  init, getPool,
  getSetting, setSetting,
  getReleaseConfig, saveReleaseConfig,
  getLicenseByKey, getLicenseById, saveLicense, updateLicense, listLicenses, setRevoked, deleteLicense,
  activations, listActivations, upsertActivation, removeActivation, updateLastSeen,
  isDeviceBound, recordDiagnostics, recentDiagnostics,
  upsertRemoteFeatureControl, remoteFeatureDirectives, listRemoteFeatureControls,
  countActivations, listDevices,
  getDeviceTelemetry, upsertHeartbeat, listDeviceTelemetry,
  listTelemetryDevices, countRecentDiagnosticErrors,
  insertOrderTelemetry, orderTelemetrySummary,
  logActivity, recentLog, restoreBackup, activitySummary, rowToLicense, rowToActivation, rowToDevice,
  rowToDeviceTelemetry, rowToRemoteFeatureControl,
};
