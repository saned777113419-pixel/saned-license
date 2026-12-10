'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { validateOrderTelemetry } = require('../src/order-telemetry');
const { insertOrderTelemetry, orderTelemetrySummary } = require('../src/pgstore');

const rawRequestId = '984321';
const requestHash = crypto.createHash('sha256').update(rawRequestId, 'utf8').digest('hex');

function validPayload() {
  return {
    device_id: 'a'.repeat(64),
    token: 'signed-license-token',
    direction: 'reject',
    request_id_hash: requestHash,
    http_code: 409,
    filter_reason: 'min_price',
    delivery_price: 12.5,
    trip_km: 4.25,
    pickup_km: 1.75,
  };
}

function mockPool(summaryRow) {
  const calls = [];
  return {
    calls,
    async query(sql, params = []) {
      calls.push({ sql: sql.replace(/\s+/g, ' ').trim(), params });
      if (/INSERT INTO order_telemetry/.test(sql)) return { rows: [] };
      if (/WITH bounds/.test(sql)) {
        return { rows: [summaryRow || {
          total: 1, last_24h: 1, latest_ts: 1700000000000,
          by_day: [], by_direction: [{ direction: 'reject', total: 1 }],
          by_reason: [{ filter_reason: 'min_price', total: 1 }],
          by_http_code: [{ http_code: 409, total: 1 }],
          avg_delivery_price: 12.5, avg_trip_km: 4.25, avg_pickup_km: 1.75,
        }] };
      }
      throw new Error('استعلام غير متوقع في اختبار القياس');
    },
  };
}

test('يقبل القياسات المجهّلة ويحافظ على sha256 والقيم الرقمية الآمنة', () => {
  const value = validateOrderTelemetry(validPayload());
  assert.equal(value.request_id_hash, requestHash);
  assert.equal(value.http_code, 409);
  assert.equal(value.trip_km, 4.25);
  assert.equal(JSON.stringify(value).includes(rawRequestId), false);

  const minimal = validPayload();
  for (const key of ['http_code', 'filter_reason', 'delivery_price', 'trip_km', 'pickup_km']) delete minimal[key];
  assert.deepEqual(validateOrderTelemetry(minimal), {
    device_id: minimal.device_id, token: minimal.token, direction: 'reject',
    request_id_hash: requestHash, http_code: null, filter_reason: null,
    delivery_price: null, trip_km: null, pickup_km: null,
  });
});

test('يرفض requestId الخام وأي بيانات شخصية أو حقول غير معروفة', () => {
  for (const extra of [
    { requestId: rawRequestId }, { request_id: rawRequestId },
    { pickupLat: 24.7 }, { vendor: 'اسم مورّد' }, { client: 'اسم عميل' },
    { note: 'نص حر' }, { session: 'runtime-session' },
  ]) {
    assert.throws(() => validateOrderTelemetry({ ...validPayload(), ...extra }), /unsupported/);
  }
});

test('يفرض الأنواع والحدود الصغيرة والرموز المطبّعة', () => {
  const invalidValues = [
    ['request_id_hash', rawRequestId], ['request_id_hash', 'A'.repeat(64)],
    ['request_id_hash', 'g'.repeat(64)], ['http_code', -1], ['http_code', 99],
    ['http_code', 200.5], ['http_code', '200'], ['delivery_price', -1],
    ['delivery_price', '12.5'], ['trip_km', Infinity], ['pickup_km', 10001],
    ['filter_reason', 'سبب حر'], ['filter_reason', 'Min Price'],
    ['filter_reason', 'x'.repeat(33)], ['direction', 'accepted'],
  ];
  for (const [field, value] of invalidValues) {
    assert.throws(() => validateOrderTelemetry({ ...validPayload(), [field]: value }), undefined, `${field}=${value}`);
  }
});

test('الإدخال عبر mock pool لا يمرر التوكن أو device_id أو requestId الخام', async () => {
  const db = mockPool();
  const telemetry = validateOrderTelemetry(validPayload());
  await insertOrderTelemetry('lic-1', 'd'.repeat(64), telemetry, db);
  assert.equal(db.calls.length, 1);
  const params = db.calls[0].params;
  assert.equal(params[0], 'lic-1');
  assert.equal(params[4], requestHash);
  assert.equal(params.includes(telemetry.token), false);
  assert.equal(params.includes(telemetry.device_id), false);
  assert.equal(params.includes(rawRequestId), false);
  assert.match(db.calls[0].sql, /^INSERT INTO order_telemetry/);
});

test('الملخص يدعم licenseId وdays ويعيد تجميعات بلا معرفات الطلبات', async () => {
  const db = mockPool();
  const summary = await orderTelemetrySummary('lic-1', 14, db);
  assert.deepEqual(db.calls[0].params, [14, 'lic-1']);
  assert.equal(summary.total, 1);
  assert.equal(summary.by_direction[0].direction, 'reject');
  assert.equal(summary.by_http_code[0].http_code, 409);
  assert.equal(summary.request_id_hash, undefined);
  assert.equal(summary.latest_ts, 1700000000000);

  await orderTelemetrySummary(null, 999, db);
  assert.deepEqual(db.calls[1].params, [90, null]);
});

test('الهجرة تحتوي request_id_hash فقط ولا عمود requestId خاماً', () => {
  const sql = fs.readFileSync(path.join(__dirname, '..', 'migrations', '004_order_telemetry.sql'), 'utf8');
  assert.match(sql, /CREATE TABLE IF NOT EXISTS order_telemetry/);
  assert.match(sql, /request_id_hash CHAR\(64\)/);
  const definitions = sql.split('\n').filter(line => !line.trim().startsWith('--')).join('\n');
  assert.doesNotMatch(definitions, /\b(requestId|request_id)\b/);
  assert.doesNotMatch(sql, /\b(pickup_lat|pickup_lng|vendor|client)\b/i);
});
