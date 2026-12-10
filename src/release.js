'use strict';

// إعداد تحديث عام بلا أسرار. صفحة الإصدار الخارجية هي مكان تنزيل المستخدم، وليس هذا الخادم.
const PACKAGE_NAME = 'net.jahez.lsposed';
const VERSION_MAX_LENGTH = 32;
const RELEASE_NOTES_MAX_LENGTH = 4000;
const DOWNLOAD_URL_MAX_LENGTH = 2048;
const MAX_VERSION_CODE = 2147483647;
const VERSION_PATTERN = /^\d+(?:\.\d+)*$/;

const DEFAULT_RELEASE = Object.freeze({
  id: PACKAGE_NAME,
  latest_version: '0.1.0',
  latest_code: 1,
  required: false,
  minimum_supported_code: 1,
  release_notes_ar: '',
  download_url: 'https://github.com/saned777113419-pixel/saned-license/releases',
  updated_at: 0,
});

function normalizeVersionName(value) {
  if (typeof value !== 'string') return null;
  const version = value.trim();
  if (!version || version.length > VERSION_MAX_LENGTH || !VERSION_PATTERN.test(version)) return null;
  return version;
}

function normalizeDownloadUrl(value) {
  if (typeof value !== 'string') return null;
  const source = value.trim();
  if (!source || source.length > DOWNLOAD_URL_MAX_LENGTH || source.includes('\0')) return null;
  try {
    const url = new URL(source);
    if (url.protocol !== 'https:' || !url.hostname || url.username || url.password) return null;
    return url.toString();
  } catch {
    return null;
  }
}

function validCode(value) {
  return Number.isSafeInteger(value) && value > 0 && value <= MAX_VERSION_CODE;
}

function sanitizeRelease(row) {
  const source = row && typeof row === 'object' && !Array.isArray(row) ? row : DEFAULT_RELEASE;
  const latestVersion = normalizeVersionName(source.latest_version) || DEFAULT_RELEASE.latest_version;
  const latestCode = validCode(source.latest_code) ? source.latest_code : DEFAULT_RELEASE.latest_code;
  let minimumCode = validCode(source.minimum_supported_code)
    ? source.minimum_supported_code
    : DEFAULT_RELEASE.minimum_supported_code;
  if (minimumCode > latestCode) minimumCode = latestCode;
  const updatedAt = Number(source.updated_at);
  return {
    id: PACKAGE_NAME,
    latest_version: latestVersion,
    latest_code: latestCode,
    required: source.required === true,
    minimum_supported_code: minimumCode,
    release_notes_ar: typeof source.release_notes_ar === 'string'
      ? source.release_notes_ar.slice(0, RELEASE_NOTES_MAX_LENGTH)
      : '',
    download_url: normalizeDownloadUrl(source.download_url) || DEFAULT_RELEASE.download_url,
    updated_at: Number.isSafeInteger(updatedAt) && updatedAt >= 0 ? updatedAt : 0,
  };
}

// تعديل جزئي: يتحقق من الحقول المرسلة ثم يدمجها مع القيم الحالية للتحقق من علاقة الأكواد.
function validateReleaseUpdate(input, current = DEFAULT_RELEASE) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, error: 'invalid json object' };
  }
  const allowed = new Set([
    'latest_version', 'latest_code', 'required', 'minimum_supported_code',
    'release_notes_ar', 'download_url',
  ]);
  const keys = Object.keys(input);
  if (!keys.length || keys.some((key) => !allowed.has(key))) {
    return { ok: false, error: 'empty update or unknown field' };
  }

  const release = sanitizeRelease(current);
  if (Object.hasOwn(input, 'latest_version')) {
    const version = normalizeVersionName(input.latest_version);
    if (!version) return { ok: false, error: 'invalid latest_version' };
    release.latest_version = version;
  }
  if (Object.hasOwn(input, 'latest_code')) {
    if (!validCode(input.latest_code)) return { ok: false, error: 'invalid latest_code' };
    release.latest_code = input.latest_code;
  }
  if (Object.hasOwn(input, 'minimum_supported_code')) {
    if (!validCode(input.minimum_supported_code)) {
      return { ok: false, error: 'invalid minimum_supported_code' };
    }
    release.minimum_supported_code = input.minimum_supported_code;
  }
  if (release.minimum_supported_code > release.latest_code) {
    return { ok: false, error: 'minimum_supported_code exceeds latest_code' };
  }
  if (Object.hasOwn(input, 'required')) {
    if (typeof input.required !== 'boolean') return { ok: false, error: 'invalid required' };
    release.required = input.required;
  }
  if (Object.hasOwn(input, 'release_notes_ar')) {
    if (typeof input.release_notes_ar !== 'string'
      || input.release_notes_ar.length > RELEASE_NOTES_MAX_LENGTH
      || input.release_notes_ar.includes('\0')) {
      return { ok: false, error: 'invalid release_notes_ar' };
    }
    release.release_notes_ar = input.release_notes_ar;
  }
  if (Object.hasOwn(input, 'download_url')) {
    const url = normalizeDownloadUrl(input.download_url);
    if (!url) return { ok: false, error: 'download_url must be a valid HTTPS release page' };
    release.download_url = url;
  }
  release.updated_at = Date.now();
  return { ok: true, release };
}

function publicRelease(row, requestedVersion) {
  const release = sanitizeRelease(row);
  return {
    valid: true,
    package: PACKAGE_NAME,
    current_version: requestedVersion,
    latest_version: release.latest_version,
    latest_code: release.latest_code,
    required: release.required,
    minimum_supported_code: release.minimum_supported_code,
    release_notes_ar: release.release_notes_ar,
    download_url: release.download_url,
  };
}

module.exports = {
  PACKAGE_NAME,
  DEFAULT_RELEASE,
  normalizeVersionName,
  normalizeDownloadUrl,
  sanitizeRelease,
  validateReleaseUpdate,
  publicRelease,
};
