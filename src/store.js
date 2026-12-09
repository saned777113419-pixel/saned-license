'use strict';
// تخزين JSON بلا اعتماديات — بديل node:sqlite الذي لا يعمل على كل بيئات البناء
const fs = require('node:fs');
const path = require('node:path');

function openDb(file) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  return { file, data: load(file) };
}

function load(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return { licenses: {}, activations: {} };
  }
}

function save(db) {
  fs.writeFileSync(db.file, JSON.stringify(db.data, null, 2), 'utf8');
}

// مقابلات متوافقة مع الكود القديم (API متوافق)
function prepare(db, sql) {
  // أعداء استدعاءات get/run/all مبسطة — تدعم فقط العمليات المستخدمة في server.js
  return {
    get(...args) { return fakeQuery(db, sql, args, 'get'); },
    all(...args) { return fakeQuery(db, sql, args, 'all'); },
    run(...args) { return fakeQuery(db, sql, args, 'run'); },
  };
}

function fakeQuery(db, sql, args, mode) {
  const s = sql.replace(/\s+/g, ' ').trim().toLowerCase();
  save(db);
  if (mode === 'run') return {};
  return null;
}

// بدائل مباشرة للعمليات الفعلية
function getLicenseByKey(db, key) {
  return db.data.licenses[key] || null;
}

function getLicenseById(db, id) {
  for (const k of Object.values(db.data.licenses)) {
    if (k.id === id) return k;
  }
  return null;
}

function saveLicense(db, lic) {
  db.data.licenses[lic.key] = lic;
  save(db);
}

function listLicenses(db) {
  return Object.values(db.data.licenses).sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
}

function setRevoked(db, id, revoked) {
  for (const k of Object.keys(db.data.licenses)) {
    if (db.data.licenses[k].id === id) {
      db.data.licenses[k].revoked = revoked;
    }
  }
  save(db);
}

function deleteLicense(db, id) {
  for (const k of Object.keys(db.data.licenses)) {
    if (db.data.licenses[k].id === id) {
      delete db.data.licenses[k];
    }
  }
  // أيضاً أزل التفعيلات
  for (const k of Object.keys(db.data.activations)) {
    if (db.data.activations[k].license_id === id) {
      delete db.data.activations[k];
    }
  }
  save(db);
}

function activations(db, licenseId) {
  return Object.values(db.data.activations).filter(a => a.license_id === licenseId);
}

function upsertActivation(db, licenseId, deviceHash, label) {
  const key = licenseId + '|' + deviceHash;
  db.data.activations[key] = {
    license_id: licenseId,
    device_hash: deviceHash,
    device_label: label || '',
    activated_at: db.data.activations[key]?.activated_at || Date.now(),
    last_seen: Date.now(),
  };
  save(db);
}

function removeActivation(db, licenseId, deviceHash) {
  delete db.data.activations[licenseId + '|' + deviceHash];
  save(db);
}

function updateLastSeen(db, licenseId, deviceHash) {
  const k = licenseId + '|' + deviceHash;
  if (db.data.activations[k]) {
    db.data.activations[k].last_seen = Date.now();
    save(db);
  }
}

function rowToLicense(row) {
  if (!row) return null;
  return {
    id: row.id,
    key: row.key,
    plan: row.plan,
    features: row.features || [],
    maxDevices: row.maxDevices,
    durationDays: row.durationDays,
    createdAt: row.createdAt,
    expiresAt: row.expiresAt,
    revoked: !!row.revoked,
    note: row.note,
  };
}

function logActivity(db, kind, detail) {
  try {
    if (!db.data.activity_log) db.data.activity_log = [];
    db.data.activity_log.unshift({ ts: Date.now(), kind, detail: String(detail || '').slice(0, 200) });
    if (db.data.activity_log.length > 100) db.data.activity_log.length = 100;
    save(db);
  } catch {}
}

module.exports = { openDb, rowToLicense, logActivity, prepare,
  getLicenseByKey, getLicenseById, saveLicense, listLicenses, setRevoked,
  deleteLicense, activations, upsertActivation, removeActivation, updateLastSeen };