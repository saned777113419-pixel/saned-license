'use strict';

// التحقق المستقل من تعديل التراخيص؛ لا يعتمد على السيرفر أو قاعدة البيانات.
const ALLOWED_FIELDS = new Set([
  'note', 'plan', 'duration_days', 'expires_at', 'max_devices',
]);
const ALLOWED_PLANS = new Set(['basic', 'pro', 'vip']);
const PG_INT_MAX = 2147483647;

function invalid(error) {
  return { ok: false, error };
}

function validateLicenseEdit(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return invalid('body must be a JSON object');
  }

  const keys = Object.keys(body);
  const unknown = keys.find((key) => !ALLOWED_FIELDS.has(key));
  if (unknown) return invalid(`field not allowed: ${unknown}`);
  if (!keys.length) return invalid('at least one editable field is required');

  const patch = {};
  for (const [field, value] of Object.entries(body)) {
    switch (field) {
      case 'note':
        if (typeof value !== 'string') return invalid('note must be a string');
        if (value.length > 1000) return invalid('note must not exceed 1000 characters');
        if (value.includes('\0')) return invalid('note must not contain null characters');
        patch.note = value;
        break;
      case 'plan':
        if (typeof value !== 'string' || !ALLOWED_PLANS.has(value)) {
          return invalid('plan must be one of: basic, pro, vip');
        }
        patch.plan = value;
        break;
      case 'duration_days':
        if (!Number.isInteger(value) || value < 0 || value > PG_INT_MAX) {
          return invalid('duration_days must be an integer >= 0 (0 = perpetual)');
        }
        patch.durationDays = value;
        break;
      case 'max_devices':
        if (!Number.isInteger(value) || value < 1 || value > PG_INT_MAX) {
          return invalid('max_devices must be an integer >= 1');
        }
        patch.maxDevices = value;
        break;
      case 'expires_at':
        if (value === null || value === 0) {
          // القيمة صفر تعني ترخيصاً دائماً وتُحفظ في Postgres كـNULL.
          patch.expiresAt = null;
        } else {
          if (!Number.isSafeInteger(value) || value < 0) {
            return invalid('expires_at must be a non-negative integer timestamp, 0, or null');
          }
          patch.expiresAt = value;
        }
        break;
      default:
        return invalid(`field not allowed: ${field}`);
    }
  }

  // صفر يوم يعني «دائم»؛ لا يجوز جمعه مع تاريخ انتهاء محدد.
  if (patch.durationDays === 0) {
    if (Object.hasOwn(patch, 'expiresAt') && patch.expiresAt !== null) {
      return invalid('duration_days = 0 requires expires_at to be 0 or null');
    }
    patch.expiresAt = null;
  }

  return { ok: true, patch };
}

module.exports = { validateLicenseEdit };
