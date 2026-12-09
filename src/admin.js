'use strict';
// أداة إدارة مفاتيح الترخيص من سطر الأوامر
// أمثلة:
//   node src/admin.js new-key --plan pro --days 30 --devices 2 --features accept,imei --note "عميل الرياض"
//   node src/admin.js list
//   node src/admin.js revoke <licenseId>
//   node src/admin.js activations <licenseId>
//   node src/admin.js rm-device <licenseId> <deviceHash>
const path = require('node:path');
const crypto = require('node:crypto');
const { openDb, rowToLicense } = require('./store');
const { randomKey } = require('./license');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
const db = openDb(path.join(DATA_DIR, 'licenses.db'));

const [, , cmd, ...rest] = process.argv;

function flag(name, def) {
  const i = rest.indexOf('--' + name);
  return i >= 0 && rest[i + 1] ? rest[i + 1] : def;
}

function fmt(ts) {
  return ts ? new Date(ts).toISOString().slice(0, 19).replace('T', ' ') : '∞';
}

switch (cmd) {
  case 'new-key': {
    const lic = {
      id: crypto.randomUUID(),
      key: randomKey(flag('prefix', 'SND')),
      plan: flag('plan', 'basic'),
      features: JSON.stringify(flag('features', '').split(',').filter(Boolean)),
      maxDevices: Number(flag('devices', 1)),
      durationDays: Number(flag('days', 30)),
      createdAt: Date.now(),
      expiresAt: Number(flag('days', 30)) === 0 ? null : Date.now() + Number(flag('days', 30)) * 86400000,
      note: flag('note', ''),
    };
    db.prepare(`INSERT INTO licenses (id,key,plan,features,max_devices,duration_days,created_at,expires_at,note)
                VALUES (?,?,?,?,?,?,?,?,?)`)
      .run(lic.id, lic.key, lic.plan, lic.features, lic.maxDevices, lic.durationDays, lic.createdAt, lic.expiresAt, lic.note);
    console.log(JSON.stringify(lic, null, 2));
    break;
  }
  case 'list': {
    const rows = db.prepare('SELECT * FROM licenses ORDER BY created_at DESC').all().map(rowToLicense);
    for (const r of rows) {
      console.log(`${r.key}  plan=${r.plan}  devices=${r.maxDevices}  exp=${fmt(r.expiresAt)}  revoked=${r.revoked}  id=${r.id}  ${r.note || ''}`);
    }
    if (!rows.length) console.log('(لا توجد مفاتيح)');
    break;
  }
  case 'revoke': {
    const id = rest[0];
    db.prepare('UPDATE licenses SET revoked = 1 WHERE id = ?').run(id);
    console.log('revoked', id);
    break;
  }
  case 'activations': {
    const rows = db.prepare('SELECT * FROM activations WHERE license_id = ?').all(rest[0]);
    for (const a of rows) console.log(`device=${a.device_hash.slice(0, 16)}…  label=${a.device_label}  last_seen=${fmt(a.last_seen)}`);
    if (!rows.length) console.log('(لا توجد أجهزة مفعلة)');
    break;
  }
  case 'rm-device': {
    db.prepare('DELETE FROM activations WHERE license_id = ? AND device_hash = ?').run(rest[0], rest[1]);
    console.log('removed device binding');
    break;
  }
  default:
    console.log('الأوامر: new-key | list | revoke <id> | activations <id> | rm-device <id> <deviceHash>');
}
