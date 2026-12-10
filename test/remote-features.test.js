'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  validateControlBody,
  validateDeviceBody,
  directivesFromRows,
  emptyDirectives,
} = require('../src/remote-features');
const {
  upsertRemoteFeatureControl,
  remoteFeatureDirectives,
  listRemoteFeatureControls,
} = require('../src/pgstore');

const LICENSE_ID = '9bc3fa52-bb9c-4c63-ae34-a60d3e24db27';
const DEVICE_HASH = 'a'.repeat(64);

function mockPool(rows = []) {
  return {
    calls: [],
    async query(sql, params = []) {
      this.calls.push({ sql: sql.replace(/\s+/g, ' ').trim(), params });
      if (/^INSERT INTO remote_feature_controls/.test(sql)) {
        return {
          rows: [{
            id: params[0], license_id: params[1], device_hash: params[2],
            feature: params[3], enabled: params[4], updated_at: params[5],
          }],
        };
      }
      return { rows };
    },
  };
}

test('الهدف الإداري صارم ويقبل global أو جهازاً كاملاً فقط', () => {
  assert.deepEqual(validateControlBody({
    license_id: LICENSE_ID, feature: 'accept', enabled: true,
  }), { licenseId: LICENSE_ID, feature: 'accept', enabled: true, deviceHash: null });
  assert.deepEqual(validateControlBody({
    license_id: LICENSE_ID, feature: 'menu', enabled: false, device_hash: DEVICE_HASH,
  }), { licenseId: LICENSE_ID, feature: 'menu', enabled: false, deviceHash: DEVICE_HASH });
  assert.deepEqual(validateControlBody({
    license_id: LICENSE_ID, feature: 'reject', enabled: false, device_hash: null,
  }).deviceHash, null);
});

test('يرفض fragments وstrings المنطقية والحقول الإضافية والميزات المجهولة', () => {
  const valid = { license_id: LICENSE_ID, feature: 'accept', enabled: false };
  const invalid = [
    null, [], 'accept', {},
    { ...valid, extra: true },
    { ...valid, license_id: LICENSE_ID.slice(0, -1) },
    { ...valid, license_id: LICENSE_ID.toUpperCase() },
    { ...valid, feature: 'accept,reject' },
    { ...valid, feature: 'unknown' },
    { ...valid, enabled: 'false' },
    { ...valid, enabled: 0 },
    { ...valid, enabled: null },
    { ...valid, device_hash: '' },
    { ...valid, device_hash: DEVICE_HASH.slice(0, 12) },
    { ...valid, device_hash: DEVICE_HASH.toUpperCase() },
    { ...valid, device_hash: false },
  ];
  for (const body of invalid) assert.throws(() => validateControlBody(body));
});

test('مصادقة الجهاز تقبل token وdevice_id فقط بلا telemetry أو أوامر زائدة', () => {
  assert.deepEqual(validateDeviceBody({ device_id: 'raw-id', token: 'body.signature' }), {
    deviceId: 'raw-id', token: 'body.signature',
  });
  for (const body of [
    null, [], {},
    { device_id: 'raw-id' },
    { token: 'body.signature' },
    { device_id: ' raw-id', token: 'body.signature' },
    { device_id: 'raw-id', token: ' body.signature' },
    { device_id: 'raw-id', token: 'body.signature.extra' },
    { device_id: 'raw-id', token: 'body/signature' },
    { device_id: 'raw-id', token: 'body.signature', features: {} },
    { device_id: 'raw-id', token: 'body.signature', command: 'accept' },
    { device_id: 1, token: 'body.signature' },
    { device_id: 'raw-id', token: false },
  ]) assert.throws(() => validateDeviceBody(body));
});

test('كل ميزة غير محددة false ولا تُشتق true من قيمة مجهولة', () => {
  assert.deepEqual(emptyDirectives(), { accept: false, reject: false, menu: false, spoof: false });
  assert.deepEqual(directivesFromRows([]), emptyDirectives());
  assert.deepEqual(directivesFromRows([
    { feature: 'accept', enabled: true, device_hash: null },
    { feature: 'other', enabled: true, device_hash: null },
    { feature: 'menu', enabled: 'true', device_hash: null },
  ]), { accept: true, reject: false, menu: false, spoof: false });
});

test('سياسة الجهاز تتقدم على global بما في ذلك false الصريح', () => {
  assert.deepEqual(directivesFromRows([
    { feature: 'accept', enabled: true, device_hash: null },
    { feature: 'accept', enabled: false, device_hash: DEVICE_HASH },
    { feature: 'menu', enabled: false, device_hash: null },
    { feature: 'menu', enabled: true, device_hash: DEVICE_HASH },
  ]), { accept: false, reject: false, menu: true, spoof: false });
});

test('mock pool: upsert يحفظ id الموجود ويستخدم ON CONFLICT والمعاملات المرتبطة', async () => {
  const pool = mockPool();
  const saved = await upsertRemoteFeatureControl({
    licenseId: LICENSE_ID, deviceHash: null, feature: 'reject', enabled: true,
  }, pool);
  assert.equal(pool.calls.length, 1);
  const call = pool.calls[0];
  assert.match(call.sql, /ON CONFLICT \(license_id, feature, COALESCE\(device_hash, ''\)\)/);
  assert.doesNotMatch(call.sql, /SET\s+id\s*=/);
  assert.deepEqual(call.params.slice(1), [LICENSE_ID, null, 'reject', true, saved.updated_at]);
  assert.deepEqual(Object.keys(saved).sort(),
    ['device_hash', 'enabled', 'feature', 'id', 'license_id', 'updated_at'].sort());
  for (const value of [LICENSE_ID, 'reject']) assert.ok(!call.sql.includes(value));
});

test('mock pool: قراءة الجهاز مرتبطة بالترخيص والهاش وقراءة الإدارة بلا أوامر', async () => {
  const rows = [{
    id: 'f85d1bb6-87df-4b07-a79a-c8cb2ba86e02', license_id: LICENSE_ID,
    device_hash: DEVICE_HASH, feature: 'spoof', enabled: true, updated_at: '123',
  }];
  const pool = mockPool(rows);
  const directives = await remoteFeatureDirectives(LICENSE_ID, DEVICE_HASH, pool);
  const all = await listRemoteFeatureControls(pool);
  assert.deepEqual(pool.calls[0].params, [LICENSE_ID, DEVICE_HASH]);
  assert.match(pool.calls[0].sql, /device_hash IS NULL OR device_hash = \$2/);
  assert.equal(directives[0].enabled, true);
  assert.equal(directives[0].updated_at, 123);
  assert.deepEqual(pool.calls[1].params, []);
  assert.equal(all.length, 1);
  assert.equal(JSON.stringify(all).includes('command'), false);
});
