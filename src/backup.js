'use strict';
// بناء ملفات النسخ الاحتياطي والتحقق منها قبل ملامسة قاعدة البيانات.
// القائمة البيضاء للحقول هنا تمنع تصدير رموز الإدارة أو مفاتيح التوقيع وأسرار البيئة.
const BACKUP_VERSION = 1;
const MAX_ACTIVITY_LOG = 500;
const MAX_COLLECTION_ITEMS = 10000;
const MAX_TIMESTAMP = 8640000000000000;

function invalid(message) {
  const error = new Error(message);
  error.statusCode = 400;
  throw error;
}

function objectAt(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    invalid(`${label} يجب أن يكون كائناً`);
  }
  return value;
}

function textAt(value, label, maxLength, allowEmpty = false) {
  if (typeof value !== 'string' || value.length > maxLength || value.includes('\u0000')) {
    invalid(`${label} يجب أن يكون نصاً صالحاً لا يتجاوز ${maxLength} حرف`);
  }
  if (!allowEmpty && !value.trim()) invalid(`${label} مطلوب`);
  return value;
}

function timestampAt(value, label, nullable = false) {
  if (nullable && value === null) return null;
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_TIMESTAMP) {
    invalid(`${label} يجب أن يكون وقتًا صالحاً بالمللي ثانية`);
  }
  return value;
}

function integerAt(value, label, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) {
    invalid(`${label} يجب أن يكون عدداً صحيحاً بين ${min} و${max}`);
  }
  return value;
}

function arrayAt(value, label, maxItems = MAX_COLLECTION_ITEMS) {
  if (!Array.isArray(value) || value.length > maxItems) {
    invalid(`${label} يجب أن يكون مصفوفة لا تتجاوز ${maxItems} عنصر`);
  }
  return value;
}

// نسخ صريح للترخيص؛ أي حقول إضافية مثل token أو privateKey لا تدخل الملف.
function exportLicense(lic) {
  return {
    id: lic.id,
    key: lic.key,
    plan: lic.plan,
    features: Array.isArray(lic.features) ? [...lic.features] : [],
    maxDevices: lic.maxDevices,
    durationDays: lic.durationDays,
    createdAt: lic.createdAt,
    expiresAt: lic.expiresAt,
    revoked: lic.revoked,
    note: lic.note,
  };
}

function exportActivation(activation) {
  return {
    license_id: activation.license_id,
    device_hash: activation.device_hash,
    device_label: activation.device_label,
    activated_at: activation.activated_at,
    last_seen: activation.last_seen,
  };
}

function exportActivity(entry) {
  // مشغّل BIGINT في pg يعيد ts نصاً؛ نحوّله ليطابق مخطط الاستيراد والتحقق منه.
  return { ts: Number(entry.ts), kind: entry.kind, detail: entry.detail };
}

function createBackup(licenses, activations, activityLog, now = new Date()) {
  // تُنشأ الحقول يدوياً، ولا تُستخدم كائنات قاعدة البيانات الخام في الاستجابة.
  return {
    version: BACKUP_VERSION,
    createdAt: now.toISOString(),
    licenses: licenses.map(exportLicense),
    activations: activations.map(exportActivation),
    activity_log: activityLog.slice(0, MAX_ACTIVITY_LOG).map(exportActivity),
  };
}

function validateLicense(value, index) {
  const label = `licenses[${index}]`;
  const lic = objectAt(value, label);
  if (!Array.isArray(lic.features) || lic.features.length > 100) {
    invalid(`${label}.features يجب أن تكون مصفوفة لا تتجاوز 100 ميزة`);
  }
  if (typeof lic.revoked !== 'boolean') invalid(`${label}.revoked يجب أن يكون قيمة منطقية`);
  return {
    id: textAt(lic.id, `${label}.id`, 128),
    key: textAt(lic.key, `${label}.key`, 128),
    plan: textAt(lic.plan, `${label}.plan`, 64),
    features: lic.features.map((feature, featureIndex) =>
      textAt(feature, `${label}.features[${featureIndex}]`, 64)),
    maxDevices: integerAt(lic.maxDevices, `${label}.maxDevices`, 1, 10000),
    durationDays: integerAt(lic.durationDays, `${label}.durationDays`, 0, 365000),
    createdAt: timestampAt(lic.createdAt, `${label}.createdAt`),
    expiresAt: timestampAt(lic.expiresAt, `${label}.expiresAt`, true),
    revoked: lic.revoked,
    note: textAt(lic.note, `${label}.note`, 2000, true),
  };
}

function validateActivation(value, index) {
  const label = `activations[${index}]`;
  const activation = objectAt(value, label);
  return {
    license_id: textAt(activation.license_id, `${label}.license_id`, 128),
    device_hash: textAt(activation.device_hash, `${label}.device_hash`, 128),
    device_label: textAt(activation.device_label, `${label}.device_label`, 120, true),
    activated_at: timestampAt(activation.activated_at, `${label}.activated_at`),
    last_seen: timestampAt(activation.last_seen, `${label}.last_seen`),
  };
}

function validateActivity(value, index) {
  const label = `activity_log[${index}]`;
  const entry = objectAt(value, label);
  return {
    ts: timestampAt(entry.ts, `${label}.ts`),
    kind: textAt(entry.kind, `${label}.kind`, 64),
    detail: textAt(entry.detail, `${label}.detail`, 1000, true),
  };
}

function validateBackup(input) {
  const root = objectAt(input, 'ملف النسخة الاحتياطية');
  if (root.version !== BACKUP_VERSION) {
    invalid(`إصدار النسخة غير مدعوم؛ المطلوب version=${BACKUP_VERSION}`);
  }
  if (typeof root.createdAt !== 'string' || !Number.isFinite(Date.parse(root.createdAt))) {
    invalid('createdAt يجب أن يكون تاريخاً صالحاً بصيغة ISO');
  }
  if (root.restore_missing !== undefined && typeof root.restore_missing !== 'boolean') {
    invalid('restore_missing يجب أن يكون قيمة منطقية');
  }
  if (root.import_activity_log !== undefined && typeof root.import_activity_log !== 'boolean') {
    invalid('import_activity_log يجب أن يكون قيمة منطقية');
  }
  if (root.restore_on_conflict !== undefined && root.restore_on_conflict !== 'skip') {
    invalid('الاستعادة لا تسمح بتحديث السجلات الموجودة؛ استخدم restore_on_conflict=skip فقط');
  }
  if (root.delete_missing === true || root.wipe === true || root.replace === true) {
    invalid('هذا المسار لا يسمح بالحذف أو الاستبدال الشامل');
  }

  const licenses = arrayAt(root.licenses, 'licenses').map(validateLicense);
  const activations = arrayAt(root.activations, 'activations').map(validateActivation);
  const activityLog = arrayAt(root.activity_log, 'activity_log', MAX_ACTIVITY_LOG).map(validateActivity);

  // رفض التكرار الملتبس؛ تكرار السجل التاريخي فقط يُزال لاحقاً أثناء الدمج.
  const licenseIds = new Set();
  const licenseKeys = new Set();
  for (const lic of licenses) {
    if (licenseIds.has(lic.id)) invalid(`معرّف ترخيص مكرر في الملف: ${lic.id}`);
    if (licenseKeys.has(lic.key)) invalid(`مفتاح ترخيص مكرر في الملف: ${lic.key}`);
    licenseIds.add(lic.id);
    licenseKeys.add(lic.key);
  }
  const activationIds = new Set();
  for (const activation of activations) {
    const uniqueId = JSON.stringify([activation.license_id, activation.device_hash]);
    if (activationIds.has(uniqueId)) invalid('يوجد تفعيل مكرر لنفس الترخيص والجهاز في الملف');
    activationIds.add(uniqueId);
  }

  return {
    backup: {
      version: BACKUP_VERSION,
      createdAt: root.createdAt,
      licenses,
      activations,
      activity_log: activityLog,
    },
    options: {
      // الوضع الافتراضي يستعيد الناقص فقط، ويمكن تعطيله لعملية دمج السجل وحدها.
      restore_missing: root.restore_missing !== false,
      import_activity_log: root.import_activity_log === true,
      restore_on_conflict: 'skip',
    },
  };
}

module.exports = {
  BACKUP_VERSION,
  MAX_ACTIVITY_LOG,
  createBackup,
  validateBackup,
};
