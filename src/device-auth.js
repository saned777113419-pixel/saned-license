'use strict';

// مصادقة موحّدة لطلبات الأجهزة الموقّعة بـEd25519 والتحقق من الربط والصلاحية في Postgres.
async function authenticateSignedDevice({
  token,
  deviceId,
  publicKey,
  verifyToken,
  hashDevice,
  store,
  requireFreshExp = true,
  now = Date.now(),
}) {
  if (typeof token !== 'string' || !token) {
    return { status: 401, error: 'bad token' };
  }
  let payload = null;
  try {
    payload = verifyToken(token, publicKey);
  } catch {}
  if (!payload || typeof payload.sub !== 'string' || typeof payload.dev !== 'string') {
    return { status: 401, error: 'bad token' };
  }
  if (requireFreshExp && (!Number.isSafeInteger(payload.exp) || payload.exp <= now)) {
    return { status: 401, error: 'bad token' };
  }
  if (typeof deviceId !== 'string' || !deviceId) {
    return { status: 403, error: 'device mismatch' };
  }
  const deviceHash = hashDevice(deviceId);
  if (deviceHash !== payload.dev) {
    return { status: 403, error: 'device mismatch' };
  }
  const lic = await store.getLicenseById(payload.sub);
  if (!lic) {
    return { status: 404, error: 'license not found' };
  }
  if (lic.revoked) {
    return { status: 403, error: 'revoked' };
  }
  if (lic.expiresAt && lic.expiresAt < now) {
    return { status: 403, error: 'expired' };
  }
  if (typeof store.isDeviceBound === 'function' && !(await store.isDeviceBound(lic.id, deviceHash))) {
    return { status: 403, error: 'device not bound' };
  }
  return { payload, lic, deviceHash };
}

module.exports = { authenticateSignedDevice };
