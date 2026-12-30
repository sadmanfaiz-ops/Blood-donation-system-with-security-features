// Educational RSA-OAEP-SHA256 using JavaScript BigInt for RSA arithmetic.
// Prime generation, modular exponentiation, OAEP, MGF1 and block handling are implemented here.
// Node's SHA-256 and cryptographically secure random-byte primitives are used only as primitives.
const crypto = require('crypto');
const { inv, powMod, generatePrime, bytesToBigInt, bigIntToBuffer } = require('./math');

const HASH_BYTES = 32;
const DEFAULT_BITS = 2048;
const ALGORITHM = 'RSA-OAEP-SHA256-BIGINT';

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

function mgf1(seed, length) {
  if (!Number.isSafeInteger(length) || length < 0) throw new Error('Invalid MGF1 output length');
  const chunks = [];
  let produced = 0;
  for (let counter = 0; produced < length; counter++) {
    if (counter > 0xffffffff) throw new Error('MGF1 output is too long');
    const counterBytes = Buffer.alloc(4);
    counterBytes.writeUInt32BE(counter);
    const block = sha256(Buffer.concat([seed, counterBytes]));
    chunks.push(block);
    produced += block.length;
  }
  return Buffer.concat(chunks).subarray(0, length);
}

function xor(left, right) {
  if (left.length !== right.length) throw new Error('OAEP mask length mismatch');
  const output = Buffer.alloc(left.length);
  for (let i = 0; i < left.length; i++) output[i] = left[i] ^ right[i];
  return output;
}

function oaepEncode(message, modulusBytes) {
  const input = Buffer.from(message);
  const maximum = modulusBytes - 2 * HASH_BYTES - 2;
  if (maximum <= 0 || input.length > maximum) throw new Error('RSA-OAEP block too large');
  const labelHash = sha256(Buffer.alloc(0));
  const padding = Buffer.alloc(modulusBytes - input.length - 2 * HASH_BYTES - 2);
  const dataBlock = Buffer.concat([labelHash, padding, Buffer.from([1]), input]);
  const seed = crypto.randomBytes(HASH_BYTES);
  const maskedDataBlock = xor(dataBlock, mgf1(seed, modulusBytes - HASH_BYTES - 1));
  const maskedSeed = xor(seed, mgf1(maskedDataBlock, HASH_BYTES));
  return Buffer.concat([Buffer.from([0]), maskedSeed, maskedDataBlock]);
}

function oaepDecode(encoded) {
  const em = Buffer.from(encoded);
  const modulusBytes = em.length;
  if (modulusBytes < 2 * HASH_BYTES + 2 || em[0] !== 0) throw new Error('Invalid RSA-OAEP block');
  const maskedSeed = em.subarray(1, 1 + HASH_BYTES);
  const maskedDataBlock = em.subarray(1 + HASH_BYTES);
  const seed = xor(maskedSeed, mgf1(maskedDataBlock, HASH_BYTES));
  const dataBlock = xor(maskedDataBlock, mgf1(seed, modulusBytes - HASH_BYTES - 1));
  const expectedLabelHash = sha256(Buffer.alloc(0));
  if (!crypto.timingSafeEqual(dataBlock.subarray(0, HASH_BYTES), expectedLabelHash)) {
    throw new Error('RSA-OAEP label hash mismatch');
  }
  let index = HASH_BYTES;
  while (index < dataBlock.length && dataBlock[index] === 0) index++;
  if (index >= dataBlock.length || dataBlock[index] !== 1) throw new Error('Invalid RSA-OAEP padding');
  return dataBlock.subarray(index + 1);
}

function generateKeyPair(bits = DEFAULT_BITS) {
  if (!Number.isInteger(bits) || bits < DEFAULT_BITS || bits % 2 !== 0) {
    throw new Error(`RSA key size must be an even integer of at least ${DEFAULT_BITS} bits`);
  }
  const publicExponent = 65537n;
  let p, q, modulus, phi;
  do {
    p = generatePrime(bits / 2);
    q = generatePrime(bits / 2);
    modulus = p * q;
    phi = (p - 1n) * (q - 1n);
  } while (p === q || modulus.toString(2).length !== bits || phi % publicExponent === 0n);
  const privateExponent = inv(publicExponent, phi);
  return {
    publicKey: { n: modulus.toString(), e: publicExponent.toString(), bits },
    privateKey: { n: modulus.toString(), d: privateExponent.toString(), bits }
  };
}

function encrypt(text, publicKey) {
  if (!publicKey || !publicKey.n || !publicKey.e) throw new Error('Invalid RSA public key');
  const n = BigInt(publicKey.n);
  const e = BigInt(publicKey.e);
  if (n <= 0n || e <= 1n) throw new Error('Invalid RSA public key parameters');
  const modulusBytes = Math.ceil(n.toString(2).length / 8);
  const maximum = modulusBytes - 2 * HASH_BYTES - 2;
  if (maximum <= 0) throw new Error('RSA modulus is too small for OAEP-SHA256');
  const bytes = Buffer.from(String(text), 'utf8');
  const blocks = [];
  for (let offset = 0; offset < bytes.length; offset += maximum) {
    const encoded = oaepEncode(bytes.subarray(offset, offset + maximum), modulusBytes);
    blocks.push(powMod(bytesToBigInt(encoded), e, n).toString());
  }
  return { algorithm: ALGORITHM, keyBits: publicKey.bits || modulusBytes * 8, blocks, length: bytes.length };
}

function decrypt(packet, privateKey) {
  if (!packet || packet.algorithm !== ALGORITHM || !Array.isArray(packet.blocks) ||
      !Number.isSafeInteger(packet.length) || packet.length < 0) {
    throw new Error('Malformed RSA ciphertext packet');
  }
  if (!privateKey || !privateKey.n || !privateKey.d) throw new Error('Invalid RSA private key');
  const n = BigInt(privateKey.n);
  const d = BigInt(privateKey.d);
  const modulusBytes = Math.ceil(n.toString(2).length / 8);
  const maximum = modulusBytes - 2 * HASH_BYTES - 2;
  const expectedBlocks = packet.length === 0 ? 0 : Math.ceil(packet.length / maximum);
  if (packet.blocks.length !== expectedBlocks) throw new Error('RSA ciphertext block count mismatch');
  const chunks = packet.blocks.map((ciphertext) => {
    const c = BigInt(ciphertext);
    if (c < 0n || c >= n) throw new Error('RSA ciphertext integer is out of range');
    return oaepDecode(bigIntToBuffer(powMod(c, d, n), modulusBytes));
  });
  return Buffer.concat(chunks).subarray(0, packet.length).toString('utf8');
}

module.exports = { ALGORITHM, generateKeyPair, encrypt, decrypt, oaepEncode, oaepDecode, mgf1 };
