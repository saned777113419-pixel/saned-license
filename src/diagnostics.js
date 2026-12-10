'use strict';

// تشخيصات تشغيلية قصيرة فقط؛ لا تُقبل رسائل الأعطال أو السجلات الكاملة.
const MAX_EVENTS = 5;
const MAX_DETAIL = 160;
const BODY_FIELDS = new Set(['device_id', 'token', 'event']);
const EVENT_FIELDS = new Set(['type', 'code', 'at', 'detail']);
const TYPES = new Set(['install', 'error', 'health']);
const CODES = new Set([
  'pine_load', 'hook_start', 'hook_installed', 'stealth_installed',
  'esp_capture', 'bridge_ready', 'token_captured', 'jni_error', 'npe',
  'anr', 'crash', 'callback_error', 'license_invalid', 'network_error',
]);

function codePointLength(value) {
  return Array.from(value).length;
}

function hasValidSurrogates(value) {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function redactSecrets(detail, secrets) {
  let safe = detail;
  // حذف القيم المعروفة أولاً، بما فيها التوكن والمعرّف الخام وبصمة الربط.
  for (const secret of secrets) {
    const value = String(secret || '');
    if (value.length >= 4) safe = safe.split(value).join('[redacted]');
  }
  return safe
    .replace(/(?:authorization\s*[:=]\s*)?bearer\s+[^\s,;]+/gi, 'authorization=[redacted]')
    .replace(/\b(authorization|device_id|android_id|driverid|token)\s*[:=]\s*[^\s,;]+/gi,
      '$1=[redacted]')
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[redacted]')
    .replace(/\+?\d[\d\s()-]{7,}\d/g, '[redacted]')
    .replace(/\b[0-9a-f]{16,64}\b/gi, '[redacted]')
    .replace(/\b[A-Z0-9_+/.=:-]{20,}\b/gi, '[redacted]');
}

function cleanDetail(value, secrets = []) {
  if (value == null) return '';
  if (typeof value !== 'string') throw new Error('event detail must be text');
  if (codePointLength(value) > MAX_DETAIL) throw new Error('event detail exceeds 160 characters');
  if (!hasValidSurrogates(value)) throw new Error('event detail is not sane UTF-8');

  // أحرف الاتجاه والتحكم تُحوّل إلى فراغات حتى لا تُخفى بيانات داخل العرض.
  const visible = value.normalize('NFC').replace(
    /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, ' ');
  return redactSecrets(visible, secrets).replace(/\s+/g, ' ').trim();
}

function plainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function validateDiagnostics(input, secrets = []) {
  if (!plainObject(input)) throw new Error('JSON object required');
  for (const key of Object.keys(input)) {
    if (!BODY_FIELDS.has(key)) throw new Error('unknown diagnostics field');
  }
  if (typeof input.device_id !== 'string' || !input.device_id.trim()
      || input.device_id.length > 256) {
    throw new Error('valid device_id required');
  }
  if (typeof input.token !== 'string' || !input.token || input.token.length > 8192) {
    throw new Error('valid signed token required');
  }
  if (!Array.isArray(input.event) || input.event.length < 1
      || input.event.length > MAX_EVENTS) {
    throw new Error('event must contain 1 to 5 entries');
  }

  const events = [];
  const seen = new Set();
  for (const item of input.event) {
    if (!plainObject(item) || !TYPES.has(item.type) || !CODES.has(item.code)) {
      throw new Error('unknown diagnostic type or code');
    }
    for (const key of Object.keys(item)) {
      if (!EVENT_FIELDS.has(key)) throw new Error('unknown diagnostic event field');
    }
    if (!Number.isSafeInteger(item.at) || item.at < 0) {
      throw new Error('event at must be a non-negative integer');
    }
    const event = {
      type: item.type,
      code: item.code,
      at: item.at,
      detail: cleanDetail(item.detail, secrets),
    };
    const key = JSON.stringify([event.type, event.code, event.at, event.detail]);
    if (seen.has(key)) continue;
    seen.add(key);
    events.push(event);
  }
  return { deviceId: input.device_id, token: input.token, events };
}

module.exports = {
  MAX_EVENTS, MAX_DETAIL, CODES, cleanDetail, validateDiagnostics,
};
