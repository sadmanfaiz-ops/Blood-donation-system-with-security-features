// Educational ECC-ElGamal over secp256k1.
// Curve arithmetic, point encoding, key derivation and ElGamal operations use BigInt.
// SHA-256/PBKDF2 and secure random bytes are used only as primitives, not symmetric encryption.
const { mod, inv, randomBetween, bytesToBigInt, bigIntToBuffer } = require('./math');
const { pbkdf2, DEFAULT_ITERATIONS } = require('./password');

const P = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F');
const N = BigInt('0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141');
const G = {
  x: BigInt('0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798'),
  y: BigInt('0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8')
};
const BLOCK_BYTES = 16;
const SHIFT = 1n << 128n;
const ALGORITHM = 'ECC-ELGAMAL-SECP256K1-BIGINT';

function isOnCurve(point) {
  if (!point || typeof point.x !== 'bigint' || typeof point.y !== 'bigint') return false;
  if (point.x < 0n || point.x >= P || point.y < 0n || point.y >= P) return false;
  return mod(point.y * point.y, P) === mod(point.x * point.x * point.x + 7n, P);
}

function parsePoint(point, label = 'point') {
  if (!point || typeof point !== 'object') throw new Error(`Invalid ECC ${label}`);
  let parsed;
  try { parsed = { x: BigInt(point.x), y: BigInt(point.y) }; }
  catch { throw new Error(`Invalid ECC ${label} coordinates`); }
  if (!isOnCurve(parsed)) throw new Error(`ECC ${label} is not on secp256k1`);
  return parsed;
}

function pointAdd(A, B) {
  if (!A) return B;
  if (!B) return A;
  if (A.x === B.x && mod(A.y + B.y, P) === 0n) return null;
  let slope;
  if (A.x === B.x && A.y === B.y) {
    if (A.y === 0n) return null;
    slope = mod(3n * A.x * A.x * inv(2n * A.y, P), P);
  } else {
    slope = mod((B.y - A.y) * inv(B.x - A.x, P), P);
  }
  const x = mod(slope * slope - A.x - B.x, P);
  const y = mod(slope * (A.x - x) - A.y, P);
  return { x, y };
}

function scalarMultiply(scalar, point = G) {
  if (typeof scalar !== 'bigint' || scalar < 0n) throw new Error('ECC scalar must be a non-negative integer');
  let result = null;
  let addend = point;
  let k = scalar % N;
  while (k > 0n) {
    if (k & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return result;
}

function powModP(base, exponent) {
  let result = 1n;
  base = mod(base, P);
  while (exponent > 0n) {
    if (exponent & 1n) result = mod(result * base, P);
    base = mod(base * base, P);
    exponent >>= 1n;
  }
  return result;
}

function encodeBlock(buffer) {
  const message = bytesToBigInt(buffer);
  for (let counter = 0n; counter < 10000n; counter++) {
    const x = message + SHIFT * counter;
    if (x >= P) break;
    const rhs = mod(x * x * x + 7n, P);
    const y = powModP(rhs, (P + 1n) / 4n);
    if (mod(y * y, P) === rhs) return { x, y };
  }
  throw new Error('Unable to encode ECC message block');
}

function decodeBlock(point) {
  if (!isOnCurve(point)) throw new Error('Invalid ECC plaintext point');
  return bigIntToBuffer(point.x % SHIFT, BLOCK_BYTES);
}

function keyPairFromScalar(privateScalar) {
  const d = BigInt(privateScalar);
  if (d < 1n || d >= N) throw new Error('ECC private scalar is out of range');
  const publicPoint = scalarMultiply(d, G);
  return {
    publicKey: { curve: 'secp256k1', x: publicPoint.x.toString(), y: publicPoint.y.toString() },
    privateKey: { curve: 'secp256k1', d: d.toString() }
  };
}

function generateKeyPair() {
  return keyPairFromScalar(randomBetween(1n, N - 1n));
}

function deriveKeyPairFromPassphrase(passphrase, salt, iterations = DEFAULT_ITERATIONS) {
  if (typeof passphrase !== 'string' || passphrase.length < 20) {
    throw new Error('KEY_VAULT_PASSPHRASE must contain at least 20 characters');
  }
  const derived = pbkdf2(passphrase, salt, iterations, 32);
  const scalar = (bytesToBigInt(derived) % (N - 1n)) + 1n;
  return keyPairFromScalar(scalar);
}

function encrypt(text, publicKey) {
  if (!publicKey || publicKey.curve !== 'secp256k1') throw new Error('Unsupported ECC public key curve');
  const Q = parsePoint(publicKey, 'public key');
  const bytes = Buffer.from(String(text), 'utf8');
  const pairs = [];
  for (let offset = 0; offset < bytes.length; offset += BLOCK_BYTES) {
    const part = bytes.subarray(offset, offset + BLOCK_BYTES);
    const padded = part.length === BLOCK_BYTES ? part : Buffer.concat([part, Buffer.alloc(BLOCK_BYTES - part.length)]);
    const messagePoint = encodeBlock(padded);
    const ephemeral = randomBetween(1n, N - 1n);
    const C1 = scalarMultiply(ephemeral, G);
    const C2 = pointAdd(messagePoint, scalarMultiply(ephemeral, Q));
    if (!C1 || !C2) throw new Error('ECC encryption produced an invalid point');
    pairs.push([C1.x.toString(), C1.y.toString(), C2.x.toString(), C2.y.toString()]);
  }
  return { algorithm: ALGORITHM, curve: 'secp256k1', length: bytes.length, blockBytes: BLOCK_BYTES, pairs };
}

function decrypt(packet, privateKey) {
  if (!packet || packet.algorithm !== ALGORITHM || packet.curve !== 'secp256k1') {
    throw new Error('Unexpected ECC packet');
  }
  const d = BigInt(privateKey?.d);
  if (d < 1n || d >= N) throw new Error('ECC private scalar is out of range');
  if (!Number.isSafeInteger(packet.length) || packet.length < 0 ||
      packet.blockBytes !== BLOCK_BYTES || !Array.isArray(packet.pairs)) {
    throw new Error('Malformed ECC ciphertext packet');
  }
  const expectedBlocks = Math.ceil(packet.length / BLOCK_BYTES);
  if (packet.pairs.length !== expectedBlocks) throw new Error('ECC ciphertext block count mismatch');

  const parts = packet.pairs.map((row) => {
    if (!Array.isArray(row) || row.length !== 4) throw new Error('Malformed ECC ciphertext block');
    const C1 = parsePoint({ x: row[0], y: row[1] }, 'ciphertext C1');
    const C2 = parsePoint({ x: row[2], y: row[3] }, 'ciphertext C2');
    const shared = scalarMultiply(d, C1);
    if (!shared) throw new Error('Invalid ECC shared point');
    const negativeShared = { x: shared.x, y: mod(-shared.y, P) };
    const messagePoint = pointAdd(C2, negativeShared);
    if (!messagePoint) throw new Error('Invalid ECC decrypted point');
    return decodeBlock(messagePoint);
  });
  return Buffer.concat(parts).subarray(0, packet.length).toString('utf8');
}

module.exports = {
  P, N, G, ALGORITHM, isOnCurve, pointAdd, scalarMultiply,
  generateKeyPair, keyPairFromScalar, deriveKeyPairFromPassphrase, encrypt, decrypt
};
