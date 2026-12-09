'use strict';
// تخزين الترخيصات والتفعيلات والسجلات في SQLite (node:sqlite المدمج في Node 22+)
const { DatabaseSync } = require('node:sqlite');
const fs = require('node:fs');
const path = require('node:path');

function openDb(file) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS licenses (
      id            TEXT PRIMARY KEY,
      key           TEXT UNIQUE NOT NULL,
      plan          TEXT NOT NULL,
      features      TEXT NOT NULL DEFAULT '[]',
      max_devices   INTEGER NOT NULL DEFAULT 1,
      duration_days INTEGER NOT NULL DEFAULT 30,
      created_at    INTEGER NOT NULL,
      expires_at    INTEGER,
      revoked       INTEGER NOT NULL DEFAULT 0,
      note          TEXT
    );
    CREATE TABLE IF NOT EXISTS activations (
      license_id    TEXT NOT NULL,
      device_hash   TEXT NOT NULL,
      device_label  TEXT,
      activated_at  INTEGER NOT NULL,
      last_seen     INTEGER,
      PRIMARY KEY (license_id, device_hash)
    );
    CREATE INDEX IF NOT EXISTS idx_act_license ON activations(license_id);

    CREATE TABLE IF NOT EXISTS activity_log (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      ts            INTEGER NOT NULL,
      kind          TEXT NOT NULL,
      detail        TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_log_ts ON activity_log(ts);
  `);
  return db;
}

function rowToLicense(row) {
  if (!row) return null;
  return {
    id: row.id,
    key: row.key,
    plan: row.plan,
    features: JSON.parse(row.features || '[]'),
    maxDevices: row.max_devices,
    durationDays: row.duration_days,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    revoked: !!row.revoked,
    note: row.note,
  };
}

function logActivity(db, kind, detail) {
  try {
    db.prepare('INSERT INTO activity_log (ts, kind, detail) VALUES (?,?,?)')
      .run(Date.now(), String(kind), String(detail || '').slice(0, 200));
  } catch (ignored) {}
}

module.exports = { openDb, rowToLicense, logActivity };