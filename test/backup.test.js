'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createBackup, validateBackup, MAX_ACTIVITY_LOG } = require('../src/backup');
const { restoreBackup } = require('../src/pgstore');

function license(id = 'lic-1', key = 'SND-TEST-1') {
  return {
    id,
    key,
    plan: 'pro',
    features: ['accept', 'speech'],
    maxDevices: 2,
    durationDays: 30,
    createdAt: 1700000000000,
    expiresAt: 1702592000000,
    revoked: false,
    note: 'عميل تجريبي',
  };
}

function activation(licenseId = 'lic-1', hash = 'a'.repeat(64)) {
  return {
    license_id: licenseId,
    device_hash: hash,
    device_label: 'جهاز تجريبي',
    activated_at: 1700000001000,
    last_seen: 1700000002000,
  };
}

function validInput() {
  return {
    version: 1,
    createdAt: '2026-01-01T00:00:00.000Z',
    licenses: [license()],
    activations: [activation()],
    activity_log: [{ ts: 1700000003000, kind: 'activate', detail: 'تفاصيل عربية' }],
  };
}

// محاكي SQL محدود يحاكي القيود والمعاملات المستخدمة في restoreBackup فقط.
function createAdapter(initial = {}) {
  const licenseIds = new Set(initial.licenseIds || []);
  const licenseKeys = new Set(initial.licenseKeys || []);
  const activationIds = new Set(initial.activationIds || []);
  const activityIds = new Set(initial.activityIds || []);
  const calls = [];
  let failOn = initial.failOn || '';
  return {
    calls,
    async query(sql, params = []) {
      const normalized = sql.replace(/\s+/g, ' ').trim();
      calls.push({ sql: normalized, params });
      if (/^(BEGIN|COMMIT|ROLLBACK|LOCK TABLE)/.test(normalized)) return { rows: [] };
      if (failOn && normalized.includes(failOn)) throw new Error('خطأ محاكاة مقصود');
      if (normalized.startsWith('INSERT INTO licenses')) {
        if (licenseIds.has(params[0]) || licenseKeys.has(params[1])) return { rows: [] };
        licenseIds.add(params[0]);
        licenseKeys.add(params[1]);
        return { rows: [{ id: params[0] }] };
      }
      if (normalized.startsWith('INSERT INTO activations')) {
        if (!licenseIds.has(params[0])) return { rows: [] };
        const uniqueId = JSON.stringify([params[0], params[1]]);
        if (activationIds.has(uniqueId)) return { rows: [] };
        activationIds.add(uniqueId);
        return { rows: [{ license_id: params[0] }] };
      }
      if (normalized.startsWith('INSERT INTO activity_log')) {
        const rows = [];
        for (let index = 0; index < params[0].length; index++) {
          const uniqueId = JSON.stringify([params[0][index], params[1][index], params[2][index]]);
          if (activityIds.has(uniqueId)) continue;
          activityIds.add(uniqueId);
          rows.push({ id: rows.length + 1 });
        }
        return { rows };
      }
      throw new Error('استعلام غير متوقع في المحاكي: ' + normalized);
    },
  };
}

test('التصدير ينسخ الحقول الآمنة فقط ويحافظ على العربية ويحدّ السجل', () => {
  const sourceLicense = { ...license(), adminToken: 'secret', privateKey: 'private-pem' };
  const sourceActivation = { ...activation(), token: 'session-token' };
  const logs = Array.from({ length: 600 }, (_, index) => ({
    ts: String(index + 1), kind: 'create', detail: 'ملاحظة عربية', private_pem: 'secret',
  }));
  const output = createBackup([sourceLicense], [sourceActivation], logs, new Date('2026-01-01T00:00:00Z'));
  assert.equal(output.licenses.length, 1);
  assert.equal(output.activity_log.length, MAX_ACTIVITY_LOG);
  assert.equal(output.activity_log[0].ts, 1);
  assert.equal(output.licenses[0].note, 'عميل تجريبي');
  assert.equal(output.licenses[0].adminToken, undefined);
  assert.equal(output.licenses[0].privateKey, undefined);
  assert.equal(output.activations[0].token, undefined);
  assert.equal(output.activity_log[0].private_pem, undefined);
  assert.match(JSON.stringify(output), /ملاحظة عربية/);
  assert.doesNotThrow(() => validateBackup(output));
});

test('التحقق يقبل ملفاً سليماً ويثبت سياسة تخطي الموجود', () => {
  const input = validInput();
  const result = validateBackup(input);
  assert.equal(result.options.restore_missing, true);
  assert.equal(result.options.import_activity_log, false);
  assert.equal(result.options.restore_on_conflict, 'skip');
  assert.deepEqual(result.backup.licenses, input.licenses);
});

test('التحقق يرفض الأنواع والإصدارات والخيارات المدمرة غير الصحيحة', () => {
  assert.throws(() => validateBackup({ ...validInput(), version: 2 }), /الإصدار|إصدار/);
  assert.throws(() => validateBackup({ ...validInput(), restore_on_conflict: 'update' }), /لا تسمح بتحديث/);
  assert.throws(() => validateBackup({ ...validInput(), delete_missing: true }), /لا يسمح بالحذف/);
  const invalidLicense = validInput();
  invalidLicense.licenses[0].revoked = 'false';
  assert.throws(() => validateBackup(invalidLicense), /revoked/);
  const invalidExpiry = validInput();
  invalidExpiry.licenses[0].expiresAt = 'دائم';
  assert.throws(() => validateBackup(invalidExpiry), /expiresAt/);
  const invalidDays = validInput();
  invalidDays.licenses[0].durationDays = 1.5;
  assert.throws(() => validateBackup(invalidDays), /durationDays/);
  const tooManyLogs = validInput();
  tooManyLogs.activity_log = Array.from({ length: 501 }, (_, index) => ({ ts: index, kind: 'x', detail: '' }));
  assert.throws(() => validateBackup(tooManyLogs), /500/);
});

test('الاستعادة تدخل الناقص وتتخطى اليتيم والتعارض وتدمج السجل', async () => {
  const adapter = createAdapter();
  const input = validInput();
  input.licenses.push(license('lic-2', 'SND-TEST-2'));
  input.activations.push(activation('missing-license', 'b'.repeat(64)));
  input.activity_log.push({ ...input.activity_log[0] });
  const { backup, options } = validateBackup({ ...input, import_activity_log: true });
  const summary = await restoreBackup(backup, options, adapter);

  assert.deepEqual(summary.imported, { licenses: 2, activations: 1, activity_log: 1 });
  assert.deepEqual(summary.skipped, { licenses: 0, activations: 1, activity_log: 1 });
  assert.equal(summary.behavior.delete_missing, false);
  assert.equal(summary.behavior.restore_on_conflict, 'skip');
  assert.ok(adapter.calls.some(call => call.sql === 'COMMIT'));
  assert.ok(adapter.calls.every(call => !/^(DELETE|UPDATE|TRUNCATE|DROP)\b/.test(call.sql)));

  // إعادة الملف نفسه لا تكرر التراخيص أو التفعيلات أو الأحداث.
  const repeated = await restoreBackup(backup, options, adapter);
  assert.deepEqual(repeated.imported, { licenses: 0, activations: 0, activity_log: 0 });
  // حدث مكرر داخل الملف + الحدث الفريد الموجود الآن في قاعدة البيانات = تخطي حدثين.
  assert.deepEqual(repeated.skipped, { licenses: 2, activations: 2, activity_log: 2 });
});

test('تعارض المفتاح مع معرّف مختلف يتخطى الترخيص وتفعيلاته بأمان', async () => {
  const adapter = createAdapter({ licenseIds: ['other-id'], licenseKeys: ['SND-TEST-1'] });
  const { backup, options } = validateBackup(validInput());
  const summary = await restoreBackup(backup, options, adapter);
  assert.equal(summary.imported.licenses, 0);
  assert.equal(summary.skipped.licenses, 1);
  assert.equal(summary.imported.activations, 0);
  assert.equal(summary.skipped.activations, 1);
});

test('تعطيل استعادة الناقص لا ينفذ إدخالات للتراخيص أو التفعيلات', async () => {
  const adapter = createAdapter();
  const { backup, options } = validateBackup({ ...validInput(), restore_missing: false });
  const summary = await restoreBackup(backup, options, adapter);
  assert.deepEqual(summary.imported, { licenses: 0, activations: 0, activity_log: 0 });
  assert.deepEqual(summary.skipped, { licenses: 1, activations: 1, activity_log: 1 });
  assert.ok(adapter.calls.every(call => !call.sql.startsWith('INSERT INTO licenses')));
  assert.ok(adapter.calls.every(call => !call.sql.startsWith('INSERT INTO activations')));
});

test('أي خطأ في قاعدة البيانات يؤدي إلى ROLLBACK', async () => {
  const adapter = createAdapter({ failOn: 'INSERT INTO activations' });
  const { backup, options } = validateBackup(validInput());
  await assert.rejects(() => restoreBackup(backup, options, adapter), /خطأ محاكاة/);
  assert.ok(adapter.calls.some(call => call.sql === 'ROLLBACK'));
  assert.ok(adapter.calls.every(call => call.sql !== 'COMMIT'));
});
