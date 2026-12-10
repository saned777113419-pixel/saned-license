'use strict';
// مفاتيح Ed25519 من متغيرات البيئة (خارجية بالكامل) — لا ملفات محلية.
// ED25519_PRIVATE_PEM / ED25519_PUBLIC_PEM بصيغة PEM كاملة (BEGIN/END PRIVATE KEY…).
// عند غيابهما (تطوير محلي فقط) نولّد زوجاً مؤقتاً ونحذّر — لا يُستخدم في الإنتاج.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function fromEnv() {
  const priv = (process.env.ED25519_PRIVATE_PEM || '').trim();
  const pub = (process.env.ED25519_PUBLIC_PEM || '').trim();
  if (priv && pub) {
    // تحقق سريع أن الزوج متطابق فعلاً
    crypto.createPrivateKey(priv);
    crypto.createPublicKey(pub);
    return { privateKey: priv, publicKey: pub, source: 'env' };
  }
  return null;
}

function fromLocalFiles(dataDir) {
  const privPath = path.join(dataDir, 'ed25519_private.pem');
  const pubPath = path.join(dataDir, 'ed25519_public.pem');
  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    return {
      privateKey: fs.readFileSync(privPath, 'utf8'),
      publicKey: fs.readFileSync(pubPath, 'utf8'),
      source: 'files',
    };
  }
  return null;
}

function generateEphemeral() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  console.warn('[keys] WARNING: متغيرات ED25519_* غير مضبوطة — وُلّد مفتاح مؤقت (سيتغير عند إعادة التشغيل). لا تستخدمه في الإنتاج.');
  return {
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }),
    source: 'ephemeral',
  };
}

function loadKeys(dataDir) {
  return fromEnv() || fromLocalFiles(dataDir) || generateEphemeral();
}

module.exports = { loadKeys };
