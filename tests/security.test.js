const { execFileSync } = require('child_process');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const testDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bloodcare-cse447-'));
process.env.NODE_ENV = 'test';
process.env.BLOODCARE_KEY_DIR = path.join(testDir, '.keys');
process.env.JWT_SECRET = crypto.randomBytes(48).toString('base64url');
process.env.INTEGRITY_SECRET = crypto.randomBytes(48).toString('base64url');
process.env.INDEX_SECRET = crypto.randomBytes(48).toString('base64url');
process.env.OTP_SECRET = crypto.randomBytes(48).toString('base64url');
process.env.KEY_VAULT_PASSPHRASE = crypto.randomBytes(64).toString('base64url');
process.env.BLOODCARE_DISABLE_SECURITY_EVENT_LOG = '1';

const rsa = require('../security/rsa');
const ecc = require('../security/eccElGamal');
const password = require('../security/password');
const integrity = require('../security/integrity');
const keyManager = require('../security/keyManager');
const cryptoService = require('../security/cryptoService');
const encryptedSchema = require('../security/encryptedSchema');

function assertKeyPathPermissions(target, expectedPosixMode, label) {
      if (process.platform !== 'win32') {
        const actualMode = fs.statSync(target).mode & 0o777;

        assert.strictEqual(
          actualMode,
          expectedPosixMode,
          `${label} must have restricted POSIX permissions`
        );

        return;
      }

      const output = execFileSync('icacls', [target], {
        encoding: 'utf8',
        windowsHide: true
      });

      console.log(`\n[ACL DEBUG] ${label}: ${target}\n${output}`);


      const aceLines = output
        .split(/\r?\n/)
        .filter(line => /:\s*(?:\([A-Z;]+\))+\s*$/i.test(line.trim()));

      const username = process.env.USERNAME;
      const domain = process.env.USERDOMAIN;

      assert(username, 'Windows username must be available for ACL testing');

      const currentUser = domain ? `${domain}\\${username}` : username;

      const expectedPrincipals = [
        currentUser,
        'BUILTIN\\Administrators',
        'NT AUTHORITY\\SYSTEM'
      ];

      assert.strictEqual(
        aceLines.length,
        expectedPrincipals.length,
        `${label} must grant access only to the current user, Administrators and SYSTEM`
      );

      for (const principal of expectedPrincipals) {
        const matchingLine = aceLines.find(line =>
          line.toLowerCase().includes(principal.toLowerCase())
        );

        assert(
          matchingLine,
          `${label} must grant Full Control to ${principal}`
        );

        assert(
          /\(F\)\s*$/i.test(matchingLine.trim()),
          `${label} must grant Full Control to ${principal}`
        );
      }
}


function fakeDoc(id, data) {
  return {
    _id: id,
    data: { ...data },
    constructor: { collection: { name: 'testrecords' }, modelName: 'TestRecord' },
    get(field) { return this.data[field]; },
    set(field, value) { this.data[field] = value; }
  };
}

(async () => {
  console.log('Initializing encrypted root vault and active RSA/ECC key version...');
  const active = keyManager.initialize();
  assert(active.version.startsWith('v'));
  console.log('PASS key vault initialization');

  const longText = 'RSA test: CSE447 — Blood donation secure profile. '.repeat(4);
  const rsaPacket = rsa.encrypt(longText, active.rsa.publicKey);
  assert.strictEqual(rsa.decrypt(rsaPacket, active.rsa.privateKey), longText);
  const badRsaPacket = JSON.parse(JSON.stringify(rsaPacket));
  badRsaPacket.blocks[0] = '0';
  assert.throws(() => rsa.decrypt(badRsaPacket, active.rsa.privateKey));
  console.log('PASS RSA-OAEP-SHA256 BigInt encryption/decryption and tamper rejection');

  const eccText = 'ECC-ElGamal test: Blood group O+, Dhaka, emergency request — বাংলা'.repeat(2);
  const eccPacket = ecc.encrypt(eccText, active.ecc.publicKey);
  assert.strictEqual(ecc.decrypt(eccPacket, active.ecc.privateKey), eccText);
  const badEccPacket = JSON.parse(JSON.stringify(eccPacket));
  badEccPacket.pairs[0][0] = '1';
  assert.throws(() => ecc.decrypt(badEccPacket, active.ecc.privateKey));
  assert.throws(() => ecc.encrypt('bad key', { curve: 'secp256k1', x: '1', y: '1' }));
  console.log('PASS ECC-ElGamal secp256k1 encryption/decryption, point validation and tamper rejection');

  const salt = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
  const ours = password.pbkdf2('CSE447-password', salt, 100000, 32);
  const reference = crypto.pbkdf2Sync('CSE447-password', salt, 100000, 32, 'sha256');
  assert(ours.equals(reference), 'Custom PBKDF2 must match the standard PBKDF2-HMAC-SHA256 reference vector');
  const stored = password.hashPassword('SecurePass!447');
  assert(password.verifyPassword('SecurePass!447', stored));
  assert(!password.verifyPassword('wrong-password', stored));
  assert(!password.verifyPassword('SecurePass!447', stored.replace('$210000$', '$999999999$')));
  console.log('PASS salted PBKDF2-HMAC-SHA256 reference match, verification and wrong-password rejection');

  const secret = 'test-integrity-secret-that-is-at-least-32-chars';
  const record = { request: 'R-100', status: 'Pending', data: 'ciphertext' };
  const mac = integrity.hmacSha256(secret, record);
  assert(integrity.verifyHmac(secret, record, mac));
  assert(!integrity.verifyHmac(secret, { ...record, status: 'Fulfilled' }, mac));
  assert(!integrity.verifyHmac(secret, record, 'not-a-valid-mac'));
  const recordMac = cryptoService.signRecord('record-1', { ciphertext: 'abc', status: 'Pending' });
  assert(cryptoService.verifyRecord('record-1', { ciphertext: 'abc', status: 'Pending' }, recordMac));
  assert(!cryptoService.verifyRecord('record-1', { ciphertext: 'abc', status: 'Fulfilled' }, recordMac));
  console.log('PASS custom HMAC-SHA256 construction and tamper detection');

  const encryptedValue = cryptoService.encryptValue('sensitive email@example.com', 'RSA');
  assert(!JSON.stringify(encryptedValue).includes('email@example.com'));
  assert.strictEqual(cryptoService.decryptValue(encryptedValue), 'sensitive email@example.com');
  assert.throws(() => cryptoService.encryptValue('plaintext', 'AES'));
  const encryptedEcc = cryptoService.encryptValue({ bloodGroup: 'O+' }, 'ECC');
  assert.deepStrictEqual(cryptoService.decryptValue(encryptedEcc), { bloodGroup: 'O+' });
  console.log('PASS field encryption dispatch uses RSA and ECC only');

  const options = { fields: { secretField: 'RSA' }, integrityFields: ['role'], indexes: {} };
  const schema = { options: { collection: 'testrecords' }, path: () => ({ isRequired: true }) };
  const validPacket = cryptoService.encryptValue('decrypted only after verification', 'RSA');
  const validFields = { secretField: encryptedSchema.canonical(validPacket), role: 'admin' };
  const validDoc = fakeDoc('record-1', {
    secretField: validPacket,
    role: 'admin',
    integrityMac: cryptoService.signRecord('record-1', validFields)
  });
  assert.strictEqual(encryptedSchema.verifyDocument(validDoc, options, schema), true);
  assert.strictEqual(validDoc.get('secretField'), 'decrypted only after verification');

  const missingMacDoc = fakeDoc('record-2', { secretField: validPacket, role: 'admin' });
  assert.throws(() => encryptedSchema.verifyDocument(missingMacDoc, options, schema), /Missing HMAC/);

  const plainDoc = fakeDoc('record-3', {
    secretField: 'plaintext',
    role: 'admin',
    integrityMac: cryptoService.signRecord('record-3', { secretField: 'plaintext', role: 'admin' })
  });
  assert.throws(() => encryptedSchema.verifyDocument(plainDoc, options, schema), /stored as plaintext/);

  const tamperedDoc = fakeDoc('record-4', {
    secretField: { ...validPacket, keyVersion: 'v123' },
    role: 'admin',
    integrityMac: cryptoService.signRecord('record-4', validFields)
  });
  assert.throws(() => encryptedSchema.verifyDocument(tamperedDoc, options, schema), /HMAC integrity verification failed/);

  const missingRequiredDoc = fakeDoc('record-5', {
    role: 'admin',
    integrityMac: cryptoService.signRecord('record-5', { secretField: undefined, role: 'admin' })
  });
  assert.throws(() => encryptedSchema.verifyDocument(missingRequiredDoc, options, schema), /Required encrypted field/);

  const v2Options = {
    fields: { secretField: 'RSA', optionalField: 'RSA' },
    integrityFields: ['role'],
    indexes: { secretField: 'secretLookup' }
  };
  const v2Schema = {
    options: { collection: 'testrecords' },
    path: field => ({ isRequired: field === 'secretField' })
  };
  const v2Secret = cryptoService.encryptValue('required v2 secret', 'RSA');
  const v2Optional = cryptoService.encryptValue('optional v2 note', 'RSA');
  const v2Base = fakeDoc('record-v2', {
    secretField: v2Secret,
    optionalField: v2Optional,
    role: 'recipient',
    secretLookup: integrity.blindIndex('index-secret', 'purpose', 'value'),
    integrityVersion: 2
  });
  const v2Signed = encryptedSchema.signedFields(
    v2Base, Object.keys(v2Options.fields), v2Options.integrityFields, v2Options.indexes, 2
  );
  const v2Mac = cryptoService.signRecord('record-v2', v2Signed);
  const validV2Doc = fakeDoc('record-v2', { ...v2Base.data, integrityMac: v2Mac });
  assert.strictEqual(encryptedSchema.verifyDocument(validV2Doc, v2Options, v2Schema), true);
  const missingOptionalV2Doc = fakeDoc('record-v2', {
    secretField: v2Secret,
    role: 'recipient',
    secretLookup: v2Base.data.secretLookup,
    integrityVersion: 2,
    integrityMac: v2Mac
  });
  assert.throws(() => encryptedSchema.verifyDocument(missingOptionalV2Doc, v2Options, v2Schema), /HMAC integrity verification failed/,
    'Version 2 HMAC must detect deletion of optional encrypted fields');

  process.env.BLOODCARE_ALLOW_LEGACY_PLAINTEXT = '1';
  const encryptedWithoutMacDuringMigration = fakeDoc('encrypted-no-mac', {
    secretField: validPacket,
    role: 'admin'
  });
  assert.throws(() => encryptedSchema.verifyDocument(encryptedWithoutMacDuringMigration, options, schema), /Missing HMAC/,
    'Migration mode must not silently re-sign already-encrypted records with missing MACs');
  const v2WithoutMacDuringMigration = fakeDoc('v2-no-mac', {
    secretField: 'replaced plaintext',
    role: 'admin',
    integrityVersion: 2
  });
  assert.throws(() => encryptedSchema.verifyDocument(v2WithoutMacDuringMigration, options, schema), /Missing HMAC/,
    'Migration mode must not re-sign a Version 3 document with a missing MAC even if ciphertext was replaced');
  const legacyDoc = fakeDoc('legacy-1', { secretField: 'legacy plaintext', role: 'admin' });
  assert.strictEqual(encryptedSchema.verifyDocument(legacyDoc, options, schema), true);
  process.env.BLOODCARE_ALLOW_LEGACY_PLAINTEXT = '0';
  console.log('PASS encrypted-schema fail-closed checks and explicit migration-only legacy mode');

  const rootVaultPath = keyManager._rootVaultPath();
  const rootVault = JSON.parse(fs.readFileSync(rootVaultPath, 'utf8'));
  assert(rootVault.encryptedRootPrivate, 'root RSA private key must be wrapped using ECC-ElGamal');
  assert(!fs.existsSync(keyManager._legacyRootPrivatePath()), 'plaintext root-private.json must not exist');
  assert(!JSON.stringify(rootVault).includes(`"d": "${active.rsa.privateKey.d}"`), 'root private exponent must not appear in vault metadata');
  assertKeyPathPermissions(rootVaultPath, 0o600, 'root vault');
  assertKeyPathPermissions(keyManager.directory, 0o700, 'key directory');
  const keyFile = keyManager._versionPath(active.version);
  assertKeyPathPermissions(
    keyFile,
    0o600,
    'operational key-version file'
  );

  assertKeyPathPermissions(
    keyManager._activePath(),
    0o600,
    'active key pointer'
  );
  const storedKeyFile = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
  assert(storedKeyFile.wrappedPrivateBundle, 'operational private keys must be wrapped with RSA root public key');
  assert(!JSON.stringify(storedKeyFile).includes(`"d": "${active.rsa.privateKey.d}"`), 'operational RSA private exponent must not be stored in plaintext');
  assert(storedKeyFile.mac, 'key version metadata must have an integrity tag');

  const oldVersion = encryptedValue.keyVersion;

  // Key metadata must fail closed even when the corresponding keys are already cached.
  const activePath = keyManager._activePath();
  const versionPath = keyManager._versionPath(oldVersion);
  const originalActiveText = fs.readFileSync(activePath, 'utf8');
  const originalVersionText = fs.readFileSync(versionPath, 'utf8');
  const originalRootVaultTextForStrictCheck = fs.readFileSync(rootVaultPath, 'utf8');

  const activeWithoutMac = JSON.parse(originalActiveText);
  delete activeWithoutMac.mac;
  fs.writeFileSync(activePath, JSON.stringify(activeWithoutMac));
  assert.throws(() => keyManager.getActive(), /Active key pointer integrity check failed/,
    'Active pointer without a MAC must be rejected; it must never be silently re-signed');
  fs.writeFileSync(activePath, originalActiveText, { mode: 0o600 });
  fs.chmodSync(activePath, 0o600);

  const versionWithoutMac = JSON.parse(originalVersionText);
  delete versionWithoutMac.mac;
  fs.writeFileSync(versionPath, JSON.stringify(versionWithoutMac));
  assert.throws(() => keyManager.getVersion(oldVersion), /Key version .* integrity check failed/,
    'Key version without a MAC must be rejected even when cached');
  fs.writeFileSync(versionPath, originalVersionText, { mode: 0o600 });
  fs.chmodSync(versionPath, 0o600);

  const rootVaultWithoutMac = JSON.parse(originalRootVaultTextForStrictCheck);
  delete rootVaultWithoutMac.mac;
  fs.writeFileSync(rootVaultPath, JSON.stringify(rootVaultWithoutMac));
  assert.throws(() => keyManager.getVersion(oldVersion), /Root key vault integrity check failed/,
    'Root vault without a MAC must be rejected even when operational keys are cached');
  fs.writeFileSync(rootVaultPath, originalRootVaultTextForStrictCheck, { mode: 0o600 });
  fs.chmodSync(rootVaultPath, 0o600);

  // Verify a changed but syntactically valid MAC is rejected as well.
  const activeTampered = JSON.parse(originalActiveText);
  activeTampered.mac = `${activeTampered.mac.slice(0, -1)}${activeTampered.mac.endsWith('0') ? '1' : '0'}`;
  fs.writeFileSync(activePath, JSON.stringify(activeTampered));
  assert.throws(() => keyManager.getActive(), /Active key pointer integrity check failed/);
  fs.writeFileSync(activePath, originalActiveText, { mode: 0o600 });
  fs.chmodSync(activePath, 0o600);

  const oldPassphrase = process.env.KEY_VAULT_PASSPHRASE;
  keyManager.clearCache();
  process.env.KEY_VAULT_PASSPHRASE = 'Incorrect-passphrase-that-is-long-enough';
  assert.throws(() => keyManager.getVersion(oldVersion), /Incorrect KEY_VAULT_PASSPHRASE/);
  process.env.KEY_VAULT_PASSPHRASE = oldPassphrase;
  keyManager.clearCache();
  assert.strictEqual(cryptoService.decryptValue(encryptedValue), 'sensitive email@example.com');

  const originalVaultText = fs.readFileSync(rootVaultPath, 'utf8');
  const tamperedVault = JSON.parse(originalVaultText);
  tamperedVault.mac = `${tamperedVault.mac.slice(0, -1)}${tamperedVault.mac.endsWith('0') ? '1' : '0'}`;
  fs.writeFileSync(rootVaultPath, JSON.stringify(tamperedVault));
  keyManager.clearCache();
  assert.throws(() => keyManager.getVersion(oldVersion), /Root key vault integrity check failed/);
  fs.writeFileSync(rootVaultPath, originalVaultText, { mode: 0o600 });
  fs.chmodSync(rootVaultPath, 0o600);
  keyManager.clearCache();

  const rotated = keyManager.rotate();
  assert.notStrictEqual(rotated.version, oldVersion);
  assert.strictEqual(cryptoService.decryptValue(encryptedValue), 'sensitive email@example.com', 'old versions must remain readable during rotation');
  const fresh = cryptoService.encryptValue('new data', 'ECC');
  assert.strictEqual(fresh.keyVersion, rotated.version);
  assert.strictEqual(cryptoService.decryptValue(fresh), 'new data');
  assert.throws(() => keyManager.getVersion('../../outside'), /Invalid or missing key version/);
  assert(!JSON.stringify(fresh).includes('new data'));
  console.log('PASS ECC-protected root vault, wrapped operational keys, owner-only permissions, tamper rejection and key rotation');

  console.log('ALL SECURITY UNIT TESTS PASSED');
})().catch(error => {
  console.error(error);
  process.exit(1);
});
