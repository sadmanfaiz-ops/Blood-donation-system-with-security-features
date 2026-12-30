const crypto = require('crypto');

function mod(a, m) {
  const r = a % m;
  return r < 0n ? r + m : r;
}

function egcd(a, b) {
  if (b === 0n) return [a, 1n, 0n];
  const [g, x, y] = egcd(b, a % b);
  return [g, y, x - (a / b) * y];
}

function inv(a, m) {
  const [g, x] = egcd(mod(a, m), m);
  if (g !== 1n) throw new Error('Modular inverse does not exist');
  return mod(x, m);
}

function powMod(base, exp, m) {
  let result = 1n;
  base = mod(base, m);
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % m;
    base = (base * base) % m;
    exp >>= 1n;
  }
  return result;
}

function randomBigInt(bits) {
  if (!Number.isInteger(bits) || bits < 1) throw new Error('Bit length must be a positive integer');
  const length = Math.ceil(bits / 8);
  const bytes = crypto.randomBytes(length);
  const excess = length * 8 - bits;
  if (excess) bytes[0] &= (0xff >>> excess);
  return BigInt(`0x${bytes.toString('hex')}`);
}

function randomBetween(min, max) {
  if (typeof min !== 'bigint' || typeof max !== 'bigint' || min > max) {
    throw new Error('Invalid random range');
  }
  const range = max - min + 1n;
  const bits = range.toString(2).length;
  let value;
  do { value = randomBigInt(bits); } while (value >= range);
  return min + value;
}

function isProbablePrime(n, rounds = 48) {
  if (n < 2n) return false;
  for (const p of [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n]) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }
  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) { d >>= 1n; s++; }
  for (let i = 0; i < rounds; i++) {
    const a = randomBetween(2n, n - 2n);
    let x = powMod(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    let passed = false;
    for (let r = 1; r < s; r++) {
      x = powMod(x, 2n, n);
      if (x === n - 1n) { passed = true; break; }
    }
    if (!passed) return false;
  }
  return true;
}

function generatePrime(bits) {
  for (;;) {
    let p = randomBigInt(bits);
    p |= (1n << BigInt(bits - 1)) | 1n;
    if (isProbablePrime(p)) return p;
  }
}

function bytesToBigInt(bytes) {
  const value = Buffer.from(bytes);
  return BigInt(`0x${value.length ? value.toString('hex') : '00'}`);
}

function bigIntToBuffer(value, length) {
  let hex = value.toString(16);
  if (hex.length % 2) hex = `0${hex}`;
  let buffer = Buffer.from(hex, 'hex');
  if (length !== undefined) {
    if (buffer.length > length) throw new Error('Integer too large');
    if (buffer.length < length) buffer = Buffer.concat([Buffer.alloc(length - buffer.length), buffer]);
  }
  return buffer;
}

module.exports = { mod, egcd, inv, powMod, randomBigInt, randomBetween, isProbablePrime, generatePrime, bytesToBigInt, bigIntToBuffer };
