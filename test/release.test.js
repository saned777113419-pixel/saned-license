'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  DEFAULT_RELEASE,
  normalizeVersionName,
  normalizeDownloadUrl,
  validateReleaseUpdate,
  publicRelease,
} = require('../src/release');

test('أسماء الإصدارات رقمية بنقاط فقط وبطول محدود', () => {
  for (const value of ['1', '0.1.0', ' 12.04.100 ', '01.002']) {
    assert.ok(normalizeVersionName(value));
  }
  for (const value of ['', '.1', '1.', 'v1.2', '1.2-beta', '1..2', '1/2',
    '1'.repeat(33), null, 1, {}]) {
    assert.equal(normalizeVersionName(value), null);
  }
});

test('روابط الإصدارات HTTPS وحدها وبلا بيانات اعتماد', () => {
  for (const value of ['http://example.com/release', 'https://user:pass@example.com/release',
    'javascript:alert(1)', '', null, 'https://example.com/' + 'x'.repeat(2048)]) {
    assert.equal(normalizeDownloadUrl(value), null);
  }
  assert.equal(normalizeDownloadUrl('https://example.com/releases/v1'),
    'https://example.com/releases/v1');
});

test('تحديث الإدارة يتحقق من الأنواع والعلاقة بين أكواد الإصدار', () => {
  const result = validateReleaseUpdate({
    latest_version: '2.1.0', latest_code: 21, minimum_supported_code: 4,
    required: true, release_notes_ar: 'تحديث مهم', download_url: 'https://example.com/releases/v2',
  });
  assert.equal(result.ok, true);
  assert.equal(result.release.latest_code, 21);
  assert.equal(result.release.required, true);
  for (const body of [{}, { id: 'other' }, { latest_code: 0 }, { latest_code: '2' },
    { minimum_supported_code: 2, latest_code: 1 }, { required: 1 },
    { download_url: 'http://example.com/release' }, { release_notes_ar: 'x'.repeat(4001) }]) {
    assert.equal(validateReleaseUpdate(body).ok, false, JSON.stringify(body));
  }
});

test('الاستجابة العامة ثابتة الشكل ولا تتضمن id أو updated_at', () => {
  const response = publicRelease(DEFAULT_RELEASE, '0.1.0');
  assert.deepEqual(response, {
    valid: true,
    package: 'net.jahez.lsposed',
    current_version: '0.1.0',
    latest_version: '0.1.0',
    latest_code: 1,
    required: false,
    minimum_supported_code: 1,
    release_notes_ar: '',
    download_url: DEFAULT_RELEASE.download_url,
  });
});
