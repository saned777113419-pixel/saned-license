'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { validateLicenseEdit, validateLicenseCreate } = require('../src/license-edit');

test('تعديل ملاحظة فقط ينتج رقعة جزئية بلا أي حقل آخر', () => {
  const result = validateLicenseEdit({ note: 'ملاحظة محدثة' });
  assert.deepEqual(result, { ok: true, patch: { note: 'ملاحظة محدثة' } });
});

test('كل الحقول المسموحة تتحول إلى أسماء التخزين الداخلية', () => {
  const expiresAt = 1893456000000;
  const result = validateLicenseEdit({
    note: '', plan: 'vip', duration_days: 90, expires_at: expiresAt, max_devices: 3,
  });
  assert.equal(result.ok, true);
  assert.deepEqual(result.patch, {
    note: '', plan: 'vip', durationDays: 90, expiresAt, maxDevices: 3,
  });
});

test('صفر يوم وصفر تاريخ يعنيان الدوام والتخزين NULL', () => {
  const result = validateLicenseEdit({ duration_days: 0, expires_at: 0 });
  assert.deepEqual(result, { ok: true, patch: { durationDays: 0, expiresAt: null } });
  assert.deepEqual(validateLicenseEdit({ duration_days: 0 }).patch, {
    durationDays: 0, expiresAt: null,
  });
  assert.deepEqual(validateLicenseEdit({ expires_at: null }).patch, { expiresAt: null });
});

test('يرفض الحقول غير المسموحة والتعديل الفارغ', () => {
  for (const body of [
    {}, { id: 'other' }, { key: 'other' }, { createdAt: 1 },
    { created_at: 1 }, { features: [] }, { revoked: true }, { note: 'x', unknown: 1 },
  ]) {
    assert.equal(validateLicenseEdit(body).ok, false);
  }
});

test('يرفض الخطط والأنواع والقيم غير الصالحة', () => {
  for (const body of [
    null, [], 'note',
    { plan: 'enterprise' }, { plan: 'PRO' }, { plan: 1 },
    { duration_days: -1 }, { duration_days: 1.5 }, { duration_days: '30' },
    { max_devices: 0 }, { max_devices: -1 }, { max_devices: 1.5 }, { max_devices: '2' },
    { expires_at: -1 }, { expires_at: 1.5 }, { expires_at: '0' }, { expires_at: false },
    { note: 1 }, { note: 'x'.repeat(1001) }, { note: 'a\0b' },
    { duration_days: 0, expires_at: 1893456000000 },
  ]) {
    assert.equal(validateLicenseEdit(body).ok, false, JSON.stringify(body));
  }
});

test('إنشاء ترخيص يحافظ على duration_days=0 كدائم ويدعم التحقق', () => {
  const now = 1700000000000;
  const perpetual = validateLicenseCreate({ plan: 'pro', duration_days: 0, max_devices: 2, note: 'عميل' }, now);
  assert.equal(perpetual.ok, true);
  assert.equal(perpetual.value.durationDays, 0);
  assert.equal(perpetual.value.expiresAt, null);
  assert.equal(perpetual.value.maxDevices, 2);

  const timed = validateLicenseCreate({}, now);
  assert.equal(timed.ok, true);
  assert.equal(timed.value.durationDays, 30);
  assert.equal(timed.value.expiresAt, now + 30 * 86400000);

  for (const bad of [
    null, [], { unknown: 1 }, { plan: 'gold' }, { duration_days: -1 },
    { max_devices: 0 }, { prefix: 'bad prefix!' }, { features: [''] },
  ]) {
    assert.equal(validateLicenseCreate(bad, now).ok, false);
  }
});
