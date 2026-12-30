// PBKDF2-HMAC-SHA256 loop implemented here for the CSE447 demonstration.
// The HMAC construction is implemented in integrity.js; SHA-256 is the hash primitive.
const crypto = require('crypto');
const { hmacBytes } = require('./integrity');

const DEFAULT_ITERATIONS = 210000;
const MIN_ITERATIONS = 100000;
const MAX_ITERATIONS = 1000000;
const SALT_BYTES = 16;
const KEY_BYTES = 32;

function pbkdf2(password, salt, iterations = DEFAULT_ITERATIONS, length = KEY_BYTES) {
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new Error(`PBKDF2 iteration count must be between ${MIN_ITERATIONS} and ${MAX_ITERATIONS}`);
  }
  if (!Number.isInteger(length) || length < 16 || length > 64) {
    throw new Error('PBKDF2 output length must be between 16 and 64 bytes');
  }
  const passphrase = Buffer.from(String(password), 'utf8');
  const saltBytes = Buffer.from(salt);
  if (saltBytes.length < SALT_BYTES) throw new Error('PBKDF2 salt must be at least 16 bytes');

  const output = [];
  let outputLength = 0;
  for (let block = 1; outputLength < length; block++) {
    if (block > 0xffffffff) throw new Error('PBKDF2 output is too long');
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(block);
    let u = hmacBytes(passphrase, Buffer.concat([saltBytes, counter]));
    const t = Buffer.from(u);
    for (let i = 1; i < iterations; i++) {
      u = hmacBytes(passphrase, u);
      for (let j = 0; j < t.length; j++) t[j] ^= u[j];
    }
    output.push(t);
    outputLength += t.length;
  }
  return Buffer.concat(output).subarray(0, length);
}

function hashPassword(password) {
  if (String(password).length < 8 || String(password).length > 128) throw new Error('Password must contain between 8 and 128 characters');
  const salt = crypto.randomBytes(SALT_BYTES);
  const derived = pbkdf2(password, salt, DEFAULT_ITERATIONS, KEY_BYTES);
  return `pbkdf2-sha256$${DEFAULT_ITERATIONS}$${salt.toString('hex')}$${derived.toString('hex')}`;
}

function verifyPassword(password, stored) {
  try {
    if (String(password).length > 128) return false;
    const [scheme, iterText, saltHex, hashHex, extra] = String(stored || '').split('$');
    if (extra !== undefined || scheme !== 'pbkdf2-sha256') return false;
    if (!/^[a-f0-9]{32}$/i.test(saltHex || '') || !/^[a-f0-9]{64}$/i.test(hashHex || '')) return false;
    const iterations = Number(iterText);
    if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) return false;
    const expected = Buffer.from(hashHex, 'hex');
    const actual = pbkdf2(password, Buffer.from(saltHex, 'hex'), iterations, expected.length);
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

module.exports = { pbkdf2, hashPassword, verifyPassword, DEFAULT_ITERATIONS, MIN_ITERATIONS, MAX_ITERATIONS };
