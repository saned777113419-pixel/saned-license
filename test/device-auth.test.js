'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const { signToken, verifyToken, hashDevice } = require('../src/license');
const { authenticateSignedDevice } = require('../src/device-auth');

const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
const pubPem = publicKey.export({ type: 'spki', format: 'pem' });

function makeStore({ lic, bound = true }) {
  return {
    async getLicenseById(id) {
      return lic && lic.id === id ? lic : null;
    },
    async isDeviceBound(licenseId, deviceHash) {
      return bound && lic && lic.id === licenseId && deviceHash === hashDevice('dev-1');
    },
  };
}

test('authenticateSignedDevice يقبل الجهاز المرتبط والرمز الساري ويرفض منتهي exp أو مفكوك الربط', async () => {
  const now = 1700000000000;
  const lic = { id: 'lic-1', plan: 'pro', features: ['accept'], revoked: false, expiresAt: null };
  const devHash = hashDevice('dev-1');

  const validToken = signToken({
    v: 1, sub: lic.id, plan: 'pro', feat: [], dev: devHash, licExp: 0, iat: now - 1000, exp: now + 60000,
  }, privPem);
  const expiredToken = signToken({
    v: 1, sub: lic.id, plan: 'pro', feat: [], dev: devHash, licExp: 0, iat: now - 10000, exp: now - 1,
  }, privPem);

  const ok = await authenticateSignedDevice({
    token: validToken, deviceId: 'dev-1', publicKey: pubPem, verifyToken, hashDevice,
    store: makeStore({ lic, bound: true }), requireFreshExp: true, now,
  });
  assert.equal(ok.error, undefined);
  assert.equal(ok.deviceHash, devHash);

  const expFail = await authenticateSignedDevice({
    token: expiredToken, deviceId: 'dev-1', publicKey: pubPem, verifyToken, hashDevice,
    store: makeStore({ lic, bound: true }), requireFreshExp: true, now,
  });
  assert.equal(expFail.status, 401);

  const refreshAllowed = await authenticateSignedDevice({
    token: expiredToken, deviceId: 'dev-1', publicKey: pubPem, verifyToken, hashDevice,
    store: makeStore({ lic, bound: true }), requireFreshExp: false, now,
  });
  assert.equal(refreshAllowed.error, undefined);

  const unbound = await authenticateSignedDevice({
    token: validToken, deviceId: 'dev-1', publicKey: pubPem, verifyToken, hashDevice,
    store: makeStore({ lic, bound: false }), requireFreshExp: true, now,
  });
  assert.equal(unbound.status, 403);
  assert.equal(unbound.error, 'device not bound');
});

test('admin.html inline script compiles cleanly', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'admin.html'), 'utf8');
  const match = html.match(/<script>([\s\S]*)<\/script>/);
  assert.ok(match, 'script block present');
  new vm.Script(match[1], { filename: 'admin.html' });
});
