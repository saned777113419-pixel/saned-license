'use strict';

const FEATURES = Object.freeze(['accept', 'reject', 'menu', 'spoof']);
const FEATURE_SET = new Set(FEATURES);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const DEVICE_HASH_RE = /^[0-9a-f]{64}$/;

function invalid(message) {
  const error = new Error(message);
  error.statusCode = 400;
  throw error;
}

function exactObject(body, allowed, required, label) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    invalid('invalid ' + label + ' body');
  }
  for (const key of Object.keys(body)) {
    if (!allowed.has(key)) invalid('unknown ' + label + ' field: ' + key);
  }
  for (const key of required) {
    if (!Object.hasOwn(body, key)) invalid('missing ' + label + ' field: ' + key);
  }
}

// حقول الهدف كلها صريحة: لا تحويل strings إلى booleans ولا قبول أجزاء أو aliases.
function validateControlBody(body) {
  exactObject(body,
    new Set(['license_id', 'feature', 'enabled', 'device_hash']),
    ['license_id', 'feature', 'enabled'], 'remote feature');

  if (typeof body.license_id !== 'string' || !UUID_RE.test(body.license_id)) {
    invalid('invalid license_id');
  }
  if (typeof body.feature !== 'string' || !FEATURE_SET.has(body.feature)) {
    invalid('invalid feature');
  }
  if (typeof body.enabled !== 'boolean') invalid('invalid enabled');
  if (Object.hasOwn(body, 'device_hash') && body.device_hash !== null
      && (typeof body.device_hash !== 'string' || !DEVICE_HASH_RE.test(body.device_hash))) {
    invalid('invalid device_hash');
  }

  return {
    licenseId: body.license_id,
    feature: body.feature,
    enabled: body.enabled,
    deviceHash: Object.hasOwn(body, 'device_hash') ? body.device_hash : null,
  };
}

function validateDeviceBody(body) {
  exactObject(body, new Set(['device_id', 'token']), ['device_id', 'token'], 'remote features');
  if (typeof body.device_id !== 'string' || !body.device_id
      || body.device_id.length > 512 || body.device_id.trim() !== body.device_id) {
    invalid('invalid device_id');
  }
  if (typeof body.token !== 'string' || !body.token || body.token.length > 16384
      || body.token.trim() !== body.token
      || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(body.token)) {
    invalid('invalid token');
  }
  return { deviceId: body.device_id, token: body.token };
}

function emptyDirectives() {
  return { accept: false, reject: false, menu: false, spoof: false };
}

// لا تُشتق enabled من أي قيمة أخرى. السياسة الخاصة بالجهاز تتقدم على العامة.
function directivesFromRows(rows) {
  const globals = new Map();
  const device = new Map();
  for (const row of Array.isArray(rows) ? rows : []) {
    if (!row || !FEATURE_SET.has(row.feature) || typeof row.enabled !== 'boolean') continue;
    const target = row.device_hash == null ? globals : device;
    target.set(row.feature, row.enabled);
  }
  const result = emptyDirectives();
  for (const feature of FEATURES) {
    if (device.has(feature)) result[feature] = device.get(feature);
    else if (globals.has(feature)) result[feature] = globals.get(feature);
  }
  return result;
}

module.exports = {
  FEATURES,
  validateControlBody,
  validateDeviceBody,
  directivesFromRows,
  emptyDirectives,
};
