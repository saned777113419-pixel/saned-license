'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { cleanDetail, validateDiagnostics, CODES } = require('../src/diagnostics');
const { isDeviceBound, recordDiagnostics, recentDiagnostics } = require('../src/pgstore');

const deviceId = 'a'.repeat(64);
const deviceHash = 'b'.repeat(64);
const signedToken = 'header.company-signature';

function input(detail = 'بوابة الترخيص جاهزة') {
  return {
    device_id: deviceId,
    token: signedToken,
    event: [{ type: 'install', code: 'bridge_ready', at: 1700000000000, detail }],
  };
}

// محاكي Pool محدود: بصمة الجهاز والترخيص فقط، وقيد فريد مثل PostgreSQL.
function createPool() {
  const bound = new Set([`lic-1|${deviceHash}`]);
  const events = new Set();
  const calls = [];
  return {
    calls,
    async query(sql, params = []) {
      const normalized = sql.replace(/\s+/g, ' ').trim();
      calls.push({ sql: normalized, params });
      if (normalized.startsWith('SELECT EXISTS')) {
        return { rows: [{ bound: bound.has(`${params[0]}|${params[1]}`) }] };
      }
      if (normalized.startsWith('INSERT INTO device_diagnostics')) {
        if (!bound.has(`${params[0]}|${params[1]}`)) return { rows: [] };
        const inserted = [];
        for (let i = 0; i < params[2].length; i++) {
          const key = JSON.stringify([params[0], params[1], params[2][i],
            params[3][i], params[4][i], params[5][i]]);
          if (events.has(key)) continue;
          events.add(key);
          inserted.push({ id: events.size });
        }
        return { rows: inserted };
      }
      if (normalized.startsWith('SELECT ts, type, code, detail, device_hash, license_id')) {
        return { rows: [{ ts: '1700000000000', type: 'error', code: 'npe',
          detail: 'مختصر', device_hash: deviceHash, license_id: 'lic-1' }] };
      }
      throw new Error('استعلام غير متوقع في المحاكي');
    },
  };
}

test('القائمة البيضاء تطابق رموز التشخيص المطلوبة وتحذف التكرار داخل الحزمة', () => {
  assert.equal(CODES.size, 14);
  const body = input();
  body.event.push({ ...body.event[0] });
  const parsed = validateDiagnostics(body);
  assert.equal(parsed.events.length, 1);
  assert.deepEqual(Object.keys(parsed.events[0]), ['type', 'code', 'at', 'detail']);
});

test('التنظيف يحذف bearer والمعرّفات والقيم السرية ويحافظ على نص عربي وكردي قصير', () => {
  const body = input('Authorization: Bearer header.company-signature جهاز device_id='
    + deviceId + ' ژێرەوەی کورت');
  const parsed = validateDiagnostics(body, [signedToken, deviceId, deviceHash]);
  const detail = parsed.events[0].detail;
  assert.ok(detail.length <= 160);
  assert.match(detail, /ژێرەوەی کورت/);
  assert.doesNotMatch(detail, /Bearer|company-signature|[ab]{64}/i);
  assert.match(detail, /device_id=\[redacted\]/);
  assert.equal(cleanDetail('سطر\nمختصر\u0000'), 'سطر مختصر');
});

test('يرفض الرسائل الطويلة والأكواد المجهولة والأنواع وUTF-8 غير السليم', () => {
  assert.throws(() => validateDiagnostics(input('x'.repeat(161))), /160/);
  assert.throws(() => validateDiagnostics(input('bad\ud800text')), /UTF-8/);
  assert.throws(() => validateDiagnostics({ ...input(), event: [
    { type: 'error', code: 'private_log', at: 1, detail: '' },
  ] }), /unknown/);
  assert.throws(() => validateDiagnostics({ ...input(), event: [
    { type: 'debug', code: 'npe', at: 1, detail: '' },
  ] }), /unknown/);
  assert.throws(() => validateDiagnostics({ ...input(), event: Array.from({ length: 6 },
    (_, at) => ({ type: 'health', code: 'token_captured', at, detail: '' })) }), /1 to 5/);
  assert.throws(() => validateDiagnostics({ ...input(), full_log: 'غير مسموح' }), /unknown/);
  assert.throws(() => validateDiagnostics({ ...input(), event: [
    { type: 'error', code: 'npe', at: 1, detail: '', stack: 'غير مسموح' },
  ] }), /unknown/);
});

test('محاكي Pool يثبت الربط ويزيل التكرار بين الحزم بلا حفظ أسرار', async () => {
  const pool = createPool();
  const parsed = validateDiagnostics(input());
  assert.equal(await isDeviceBound('lic-1', deviceHash, pool), true);
  assert.equal(await isDeviceBound('lic-1', 'c'.repeat(64), pool), false);
  assert.equal(await recordDiagnostics('lic-1', deviceHash, parsed.events, pool), 1);
  assert.equal(await recordDiagnostics('lic-1', deviceHash, parsed.events, pool), 0);
  assert.equal(await recordDiagnostics('other-license', deviceHash, parsed.events, pool), 0);
  const serialized = JSON.stringify(pool.calls);
  assert.doesNotMatch(serialized, new RegExp(deviceId));
  assert.doesNotMatch(serialized, /header\.company-signature/);
});

test('عرض الإدارة محدود إلى 160 سطراً ويعيد الحقول المشخصة فقط', async () => {
  const pool = createPool();
  const rows = await recentDiagnostics(10000, pool);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].ts, 1700000000000);
  assert.deepEqual(Object.keys(rows[0]).sort(),
    ['code', 'detail', 'device_hash', 'license_id', 'ts', 'type'].sort());
  const read = pool.calls[pool.calls.length - 1];
  assert.deepEqual(read.params, [160]);
});
