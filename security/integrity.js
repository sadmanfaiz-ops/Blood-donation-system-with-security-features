// HMAC-SHA256 construction built from the SHA-256 hash primitive.
// SHA-256 itself is provided by Node.js; no symmetric encryption is used.
const crypto = require('crypto');

const BLOCK_SIZE = 64;

function sha256(data) {
  return crypto.createHash('sha256').update(Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8')).digest();
}

function stableValue(value) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'bigint') return { $bigint: value.toString() };
  if (value instanceof Date) return { $date: value.toISOString() };
  if (Buffer.isBuffer(value)) return { $buffer: value.toString('base64') };
  if (value && typeof value.toHexString === 'function') return { $objectId: value.toHexString() };
  if (Array.isArray(value)) return value.map(stableValue);
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      const item = value[key];
      if (item !== undefined) out[key] = stableValue(item);
    }
    return out;
  }
  return value;
}

function serialize(data) {
  if (Buffer.isBuffer(data)) return Buffer.from(data);
  if (data instanceof Uint8Array) return Buffer.from(data);
  return Buffer.from(typeof data === 'string' ? data : JSON.stringify(stableValue(data)), 'utf8');
}

function hmacBytes(secret, data) {
  const keyInput = Buffer.isBuffer(secret) ? Buffer.from(secret) : Buffer.from(String(secret), 'utf8');
  if (!keyInput.length) throw new Error('HMAC secret must not be empty');
  let key = keyInput.length > BLOCK_SIZE ? sha256(keyInput) : keyInput;
  if (key.length < BLOCK_SIZE) key = Buffer.concat([key, Buffer.alloc(BLOCK_SIZE - key.length)]);
  const innerPad = Buffer.alloc(BLOCK_SIZE);
  const outerPad = Buffer.alloc(BLOCK_SIZE);
  for (let i = 0; i < BLOCK_SIZE; i++) {
    innerPad[i] = key[i] ^ 0x36;
    outerPad[i] = key[i] ^ 0x5c;
  }
  const inner = sha256(Buffer.concat([innerPad, serialize(data)]));
  return sha256(Buffer.concat([outerPad, inner]));
}

function hmacSha256(secret, data) {
  return hmacBytes(secret, data).toString('hex');
}

function verifyHmac(secret, data, mac) {
  try {
    const supplied = String(mac || '');
    if (!/^[a-f0-9]{64}$/i.test(supplied)) return false;
    const expected = hmacBytes(secret, data);
    const actual = Buffer.from(supplied, 'hex');
    return actual.length === expected.length && crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

function blindIndex(secret, purpose, value) {
  const normalized = String(value ?? '').trim().toLowerCase();
  return hmacSha256(secret, `${String(purpose)}:${normalized}`);
}

module.exports = { sha256, serialize, hmacBytes, hmacSha256, verifyHmac, blindIndex };
