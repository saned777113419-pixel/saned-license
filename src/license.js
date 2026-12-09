'use strict';
// إدارة المفاتيح والتوكن الموقّع بـEd25519
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const B32 = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // بدون أحرف ملتبسة

function ensureKeyPair(dataDir) {
  const privPath = path.join(dataDir, 'ed25519_private.pem');
  const pubPath = path.join(dataDir, 'ed25519_public.pem');
  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    return {
      privateKey: fs.readFileSync(privPath, 'utf8'),
      publicKey: fs.readFileSync(pubPath, 'utf8'),
    };
  }
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.writeFileSync(privPath, privPem, { mode: 0o600 });
  fs.writeFileSync(pubPath, pubPem);
  return { privateKey: privPem, publicKey: pubPem };
}

function randomKey(prefix = 'SND') {
  const bytes = crypto.randomBytes(20);
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += B32[bytes[i] % B32.length];
  const groups = out.match(/.{1,5}/g).slice(0, 4).join('-');
  return `${prefix}-${groups}`;
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function signToken(payload, privateKeyPem) {
  const body = b64url(JSON.stringify(payload));
  const sig = crypto.sign(null, Buffer.from(body), crypto.createPrivateKey(privateKeyPem));
  return `${body}.${b64url(sig)}`;
}

function verifyToken(token, publicKeyPem) {
  const [body, sig] = String(token || '').split('.');
  if (!body || !sig) return null;
  const ok = crypto.verify(
    null,
    Buffer.from(body),
    crypto.createPublicKey(publicKeyPem),
    Buffer.from(sig, 'base64url')
  );
  if (!ok) return null;
  try {
    return JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

function hashDevice(deviceId) {
  return crypto.createHash('sha256').update(String(deviceId), 'utf8').digest('hex');
}

module.exports = { ensureKeyPair, randomKey, signToken, verifyToken, hashDevice, b64url };
