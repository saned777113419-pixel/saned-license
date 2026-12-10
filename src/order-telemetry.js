'use strict';

// قياس قرارات الطلبات فقط: لا يقبل requestId الخام أو أي حقول تعريفية إضافية.
const ALLOWED_FIELDS = new Set([
  'device_id', 'token', 'direction', 'request_id_hash', 'http_code',
  'filter_reason', 'delivery_price', 'trip_km', 'pickup_km',
]);
const DIRECTIONS = new Set(['accept', 'reject', 'ignore']);
const SHA256_HEX = /^[0-9a-f]{64}$/;
const REASON = /^[a-z][a-z0-9_]{0,31}$/;

function invalid(message) {
  const error = new Error(message);
  error.statusCode = 400;
  return error;
}

function requiredText(value, field, maxLength) {
  if (typeof value !== 'string' || value.length < 1 || value.length > maxLength || /[\u0000-\u001f\u007f]/.test(value)) {
    throw invalid(`${field} must be a short safe string`);
  }
  return value;
}

function optionalNumber(input, field, max, integer = false) {
  if (!Object.hasOwn(input, field)) return null;
  const value = input[field];
  if (typeof value !== 'number' || !Number.isFinite(value)
      || (integer && !Number.isInteger(value)) || value < 0 || value > max) {
    throw invalid(`${field} must be a safe ${integer ? 'integer' : 'number'}`);
  }
  return value;
}

function validateOrderTelemetry(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw invalid('JSON object required');
  }
  for (const field of Object.keys(input)) {
    if (!ALLOWED_FIELDS.has(field)) throw invalid(`unsupported telemetry field: ${field}`);
  }

  const deviceId = requiredText(input.device_id, 'device_id', 256);
  const token = requiredText(input.token, 'token', 4096);
  if (typeof input.direction !== 'string' || !DIRECTIONS.has(input.direction)) {
    throw invalid('direction must be accept, reject, or ignore');
  }
  if (typeof input.request_id_hash !== 'string' || !SHA256_HEX.test(input.request_id_hash)) {
    throw invalid('request_id_hash must be lowercase sha256 hex');
  }

  let filterReason = null;
  if (Object.hasOwn(input, 'filter_reason')) {
    if (typeof input.filter_reason !== 'string' || !REASON.test(input.filter_reason)) {
      throw invalid('filter_reason must be a short normalized code');
    }
    filterReason = input.filter_reason;
  }

  // رمز HTTP الحقيقي فقط؛ أخطاء الشبكة (-1) تُحذف من جهاز العميل ولا تُخزّن كرمز HTTP.
  let httpCode = optionalNumber(input, 'http_code', 599, true);
  if (httpCode !== null && httpCode < 100) throw invalid('http_code must be between 100 and 599');

  return {
    device_id: deviceId,
    token,
    direction: input.direction,
    request_id_hash: input.request_id_hash,
    http_code: httpCode,
    filter_reason: filterReason,
    delivery_price: optionalNumber(input, 'delivery_price', 1000000),
    trip_km: optionalNumber(input, 'trip_km', 10000),
    pickup_km: optionalNumber(input, 'pickup_km', 10000),
  };
}

module.exports = { validateOrderTelemetry };
