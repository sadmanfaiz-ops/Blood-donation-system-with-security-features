const keyManager = require('./keyManager');
const rsa = require('./rsa');
const ecc = require('./eccElGamal');
const { hmacSha256, verifyHmac, blindIndex } = require('./integrity');

function requiredSecret(name, minimumLength = 32) {
  const value = process.env[name];
  if (!value || value.length < minimumLength) {
    throw new Error(`${name} must be configured with at least ${minimumLength} characters`);
  }
  return value;
}

function encryptValue(value, algorithm) {
  if (!['RSA', 'ECC'].includes(algorithm)) throw new Error(`Unsupported asymmetric encryption algorithm: ${algorithm}`);
  const bundle = keyManager.getActive();
  const plain = JSON.stringify(value);
  const payload = algorithm === 'RSA'
    ? rsa.encrypt(plain, bundle.rsa.publicKey)
    : ecc.encrypt(plain, bundle.ecc.publicKey);
  return { __encrypted: true, algorithm, keyVersion: bundle.version, payload };
}

function decryptValue(packet) {
  if (!packet || packet.__encrypted !== true) return packet;
  if (!['RSA', 'ECC'].includes(packet.algorithm)) throw new Error('Encrypted packet uses an unsupported algorithm');
  if (!packet.keyVersion || !packet.payload) throw new Error('Encrypted packet is missing required metadata');
  const bundle = keyManager.getVersion(packet.keyVersion);
  const plain = packet.algorithm === 'RSA'
    ? rsa.decrypt(packet.payload, bundle.rsa.privateKey)
    : ecc.decrypt(packet.payload, bundle.ecc.privateKey);
  return JSON.parse(plain);
}

function makeBlindIndex(purpose, value) {
  return blindIndex(requiredSecret('INDEX_SECRET'), purpose, value);
}

function signRecord(id, fields) {
  return hmacSha256(requiredSecret('INTEGRITY_SECRET'), { id: String(id), fields });
}

function verifyRecord(id, fields, mac) {
  return verifyHmac(requiredSecret('INTEGRITY_SECRET'), { id: String(id), fields }, mac);
}

module.exports = { encryptValue, decryptValue, makeBlindIndex, signRecord, verifyRecord };
