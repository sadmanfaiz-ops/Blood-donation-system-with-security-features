const { execFileSync } = require('child_process');
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const rsa = require('./rsa');
const ecc = require('./eccElGamal');
const { hmacSha256, verifyHmac } = require('./integrity');

const VAULT_KDF_ITERATIONS = 210000;

function requiredSecret(name, minimumLength = 32) {
  const value = process.env[name];
  if (!value || value.length < minimumLength) {
    throw new Error(`${name} must be configured with at least ${minimumLength} characters. Run "npm run setup" and keep your .env file private.`);
  }
  return value;
}

function publicKeyEqual(a, b) {
  return !!a && !!b && String(a.curve) === String(b.curve) &&
    String(a.x) === String(b.x) && String(a.y) === String(b.y);
}

class KeyManager {
  constructor(directory = process.env.BLOODCARE_KEY_DIR || path.resolve(__dirname, '..', '.keys')) {
    this.directory = directory;
    this.cache = new Map();
    this.rootPrivateCache = null;
    this.rootPublicCache = null;
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    this._restrictDirectory();
  }

  _applyWindowsAcl(target, isDirectory) {
      const username = process.env.USERNAME;
      const domain = process.env.USERDOMAIN;

      if (!username) {
        throw new Error(
          'Cannot determine the current Windows account for key ACL protection.'
        );
      }

      const currentUser = domain ? `${domain}\\${username}` : username;
      const inheritance = isDirectory ? '(OI)(CI)' : '';

      const grants = [
        `${currentUser}:${inheritance}F`,
        `*S-1-5-32-544:${inheritance}F`,
        `*S-1-5-18:${inheritance}F`
      ];

      try {
        execFileSync(
          'icacls',
          [target, '/inheritance:r', '/grant:r', ...grants],
          {
            windowsHide: true,
            stdio: 'pipe'
          }
        );
      } catch (error) {
        const details = error.stderr
          ? error.stderr.toString()
          : error.message;

        throw new Error(
          `Unable to secure Windows key permissions for ${target}: ${details}`
        );
      }
    }

    _restrictWindowsPath(target) {
      const stats = fs.lstatSync(target);

      if (stats.isSymbolicLink()) {
        throw new Error(
          `Symbolic links are not permitted inside the key directory: ${target}`
        );
      }

      const isDirectory = stats.isDirectory();

      this._applyWindowsAcl(target, isDirectory);

      if (isDirectory) {
        for (const name of fs.readdirSync(target)) {
          this._restrictWindowsPath(path.join(target, name));
        }
      }
    }

    _restrictDirectory() {
      if (process.platform === 'win32') {
        this._restrictWindowsPath(this.directory);
        return;
      }

      fs.chmodSync(this.directory, 0o700);
    }

    _restrictFile(file, mode = 0o600) {
      if (process.platform === 'win32') {
        this._applyWindowsAcl(file, false);
        return;
      }

      fs.chmodSync(file, mode);
    }

  _activePath() { return path.join(this.directory, 'active.json'); }
  _versionPath(version) { return path.join(this.directory, `key-${version}.json`); }
  _rootVaultPath() { return path.join(this.directory, 'root-vault.json'); }
  _legacyRootPrivatePath() { return path.join(this.directory, 'root-private.json'); }
  _legacyRootPublicPath() { return path.join(this.directory, 'root-public.json'); }

  _writeJson(file, value, mode = 0o600) {
      const temporary =
        `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;

      fs.writeFileSync(
        temporary,
        JSON.stringify(value, null, 2),
        { flag: 'wx', mode }
      );

      this._restrictFile(temporary, mode);
      fs.renameSync(temporary, file);
      this._restrictFile(file, mode);
      this._restrictDirectory();
  }

  _sign(record) {
    const unsigned = { ...record };
    delete unsigned.mac;
    return hmacSha256(requiredSecret('INTEGRITY_SECRET'), unsigned);
  }

  _verifySigned(record, label) {
    if (!record || typeof record !== 'object' || !record.mac ||
        !verifyHmac(requiredSecret('INTEGRITY_SECRET'), (() => {
          const unsigned = { ...record };
          delete unsigned.mac;
          return unsigned;
        })(), record.mac)) {
      throw new Error(`${label} integrity check failed. Restore a trusted .keys backup.`);
    }
  }

  _vaultPassphrase() {
    return requiredSecret('KEY_VAULT_PASSPHRASE', 20);
  }

  _writeRootVault(rootPrivateKey, rootPublicKey) {
    if (String(rootPrivateKey.n) !== String(rootPublicKey.n)) {
      throw new Error('RSA root public/private keypair does not match');
    }
    const salt = crypto.randomBytes(16);
    const wrappingPair = ecc.deriveKeyPairFromPassphrase(this._vaultPassphrase(), salt, VAULT_KDF_ITERATIONS);
    const encryptedRootPrivate = ecc.encrypt(JSON.stringify(rootPrivateKey), wrappingPair.publicKey);
    const record = {
      format: 'BloodCare-CSE447-RootVault-v2',
      createdAt: new Date().toISOString(),
      kdf: { name: 'PBKDF2-HMAC-SHA256', iterations: VAULT_KDF_ITERATIONS, salt: salt.toString('hex') },
      wrapping: { algorithm: ecc.ALGORITHM, curve: 'secp256k1', publicKey: wrappingPair.publicKey },
      rootPublicKey,
      encryptedRootPrivate
    };
    record.mac = this._sign(record);
    this._writeJson(this._rootVaultPath(), record, 0o600);
    this.rootPrivateCache = rootPrivateKey;
    this.rootPublicCache = rootPublicKey;
    this.rootVaultMacCache = record.mac;
  }

  _unlockRoot() {
    // Always verify the on-disk vault before consulting the in-memory cache.
    // This prevents a previously cached key from masking later file tampering.
    const vaultPath = this._rootVaultPath();
    if (!fs.existsSync(vaultPath)) throw new Error('Encrypted root key vault is missing. Restore the complete .keys backup.');
    const record = JSON.parse(fs.readFileSync(vaultPath, 'utf8'));
    this._verifySigned(record, 'Root key vault');
    if (record.format !== 'BloodCare-CSE447-RootVault-v2' ||
        record.kdf?.name !== 'PBKDF2-HMAC-SHA256' ||
        record.wrapping?.algorithm !== ecc.ALGORITHM ||
        record.wrapping?.curve !== 'secp256k1') {
      throw new Error('Unsupported or malformed root key vault format');
    }
    const salt = Buffer.from(String(record.kdf.salt || ''), 'hex');
    if (salt.length !== 16 || !Number.isInteger(record.kdf.iterations) ||
        record.kdf.iterations < 100000 || record.kdf.iterations > 1000000) {
      throw new Error('Invalid root key vault KDF parameters');
    }
    if (this.rootPrivateCache && this.rootPublicCache &&
        this.rootVaultMacCache === record.mac &&
        String(this.rootPublicCache.n) === String(record.rootPublicKey?.n)) {
      return { privateKey: this.rootPrivateCache, publicKey: this.rootPublicCache };
    }
    const wrappingPair = ecc.deriveKeyPairFromPassphrase(
      this._vaultPassphrase(), salt, record.kdf.iterations
    );
    if (!publicKeyEqual(wrappingPair.publicKey, record.wrapping.publicKey)) {
      throw new Error('Incorrect KEY_VAULT_PASSPHRASE or damaged root key vault');
    }
    let rootPrivateKey;
    try {
      rootPrivateKey = JSON.parse(ecc.decrypt(record.encryptedRootPrivate, wrappingPair.privateKey));
    } catch {
      throw new Error('Unable to unlock root private key. Check KEY_VAULT_PASSPHRASE and restore a valid backup.');
    }
    if (!rootPrivateKey?.n || !rootPrivateKey?.d ||
        String(rootPrivateKey.n) !== String(record.rootPublicKey?.n)) {
      throw new Error('Decrypted RSA root private key does not match its public key');
    }
    this.rootPrivateCache = rootPrivateKey;
    this.rootPublicCache = record.rootPublicKey;
    this.rootVaultMacCache = record.mac;
    return { privateKey: rootPrivateKey, publicKey: record.rootPublicKey };
  }

  ensureRoot() {
    if (fs.existsSync(this._rootVaultPath())) {
      this._unlockRoot();
      if (fs.existsSync(this._legacyRootPrivatePath())) {
        throw new Error('A plaintext legacy root-private.json file is present beside the encrypted vault. Stop the application, back up .keys, and remove the legacy file only after confirming the encrypted vault is valid.');
      }
      return;
    }

    const legacyPrivateExists = fs.existsSync(this._legacyRootPrivatePath());
    const legacyPublicExists = fs.existsSync(this._legacyRootPublicPath());
    const versionFiles = fs.readdirSync(this.directory).filter(name => /^key-v\d+\.json$/.test(name));
    const activeExists = fs.existsSync(this._activePath());

    if (legacyPrivateExists || legacyPublicExists) {
      throw new Error('Legacy plaintext RSA root key files were detected. They are not upgraded automatically because their integrity cannot be authenticated. Restore a trusted encrypted .keys backup or use the documented offline migration procedure after a backup.');
    }
    if (versionFiles.length || activeExists) {
      throw new Error('Key version files exist but the encrypted root key vault is missing. Do not generate new keys; restore the matching .keys backup.');
    }

    const rootPair = rsa.generateKeyPair(2048);
    this._writeRootVault(rootPair.privateKey, rootPair.publicKey);
  }

  hasKeys() {
    return fs.existsSync(this._activePath());
  }

  generate() {
    this.ensureRoot();
    const existingVersions = this.listVersions();
    if (fs.existsSync(this._activePath())) {
      this.getActive(); // refuse to rotate from a tampered or unsigned active pointer
    } else if (existingVersions.length) {
      throw new Error('Key version files exist but the active key pointer is missing. Restore a trusted .keys backup before generating keys.');
    }
    const root = this._unlockRoot();
    const version = `v${Date.now()}${crypto.randomInt(100000, 999999)}`;
    const bundle = {
      version,
      createdAt: new Date().toISOString(),
      rsa: rsa.generateKeyPair(2048),
      ecc: ecc.generateKeyPair()
    };
    const wrappedPrivateBundle = rsa.encrypt(JSON.stringify(bundle), root.publicKey);
    const record = {
      format: 'BloodCare-CSE447-KeyVersion-v2',
      version,
      createdAt: bundle.createdAt,
      publicKeys: { rsa: bundle.rsa.publicKey, ecc: bundle.ecc.publicKey },
      wrappedPrivateBundle
    };
    record.mac = this._sign(record);
    this._writeJson(this._versionPath(version), record, 0o600);
    this.cache.set(version, { bundle, mac: record.mac });

    const active = { format: 'BloodCare-CSE447-ActiveKey-v2', version, file: path.basename(this._versionPath(version)) };
    active.mac = this._sign(active);
    this._writeJson(this._activePath(), active, 0o600);
    return bundle;
  }

  initialize() {
    this.ensureRoot();
    if (this.hasKeys()) return this.getActive();
    return this.generate();
  }

  getVersion(version) {
    const normalizedVersion = String(version || '');
    if (!/^v\d+$/.test(normalizedVersion)) throw new Error('Invalid or missing key version');
    const file = this._versionPath(normalizedVersion);
    if (!fs.existsSync(file)) throw new Error(`Key version ${normalizedVersion} is unavailable; restore the key backup`);

    const record = JSON.parse(fs.readFileSync(file, 'utf8'));
    // Every version record must be signed. Missing MACs are corruption, not a migration hint.
    this._verifySigned(record, `Key version ${normalizedVersion}`);
    if (record.format !== 'BloodCare-CSE447-KeyVersion-v2' ||
        record.version !== normalizedVersion ||
        !record.wrappedPrivateBundle ||
        !record.publicKeys?.rsa?.n ||
        !record.publicKeys?.ecc?.x ||
        !record.publicKeys?.ecc?.y) {
      throw new Error(`Key version ${normalizedVersion} is malformed or uses an unsupported format`);
    }

    const root = this._unlockRoot(); // verifies the root-vault MAC even when the operational key is cached
    const cached = this.cache.get(normalizedVersion);
    if (cached && cached.mac === record.mac) return cached.bundle;

    let bundle;
    try {
      bundle = JSON.parse(rsa.decrypt(record.wrappedPrivateBundle, root.privateKey));
    } catch {
      throw new Error(`Key version ${normalizedVersion} private bundle could not be unwrapped`);
    }

    if (bundle.version !== normalizedVersion ||
        String(bundle.rsa?.publicKey?.n) !== String(record.publicKeys.rsa.n) ||
        String(bundle.ecc?.publicKey?.x) !== String(record.publicKeys.ecc.x) ||
        String(bundle.ecc?.publicKey?.y) !== String(record.publicKeys.ecc.y)) {
      throw new Error(`Key version ${normalizedVersion} public/private key metadata mismatch`);
    }

    this.cache.set(normalizedVersion, { bundle, mac: record.mac });
    return bundle;
  }

  getActive() {
    if (!fs.existsSync(this._activePath())) throw new Error('Active key pointer is missing; restore the trusted .keys backup');
    const active = JSON.parse(fs.readFileSync(this._activePath(), 'utf8'));
    this._verifySigned(active, 'Active key pointer');
    if (active.format !== 'BloodCare-CSE447-ActiveKey-v2' ||
        !/^v\d+$/.test(String(active.version || '')) ||
        active.file !== path.basename(this._versionPath(active.version))) {
      throw new Error('Active key pointer is malformed or uses an unsupported format');
    }
    return this.getVersion(active.version);
  }

  getPublicKeys() {
    const bundle = this.getActive();
    return { version: bundle.version, rsa: bundle.rsa.publicKey, ecc: bundle.ecc.publicKey };
  }

  rotate() {
    if (!this.hasKeys()) throw new Error('Cannot rotate keys because no trusted active key exists');
    this.getActive(); // validate the active pointer and active version before rotation
    for (const fileName of this.listVersions()) {
      const version = fileName.slice('key-'.length, -'.json'.length);
      this.getVersion(version); // ensure every retained version is authentic and decryptable
    }
    return this.generate();
  }

  listVersions() {
    return fs.readdirSync(this.directory).filter(name => /^key-v\d+\.json$/.test(name)).sort();
  }

  clearCache() {
    this.cache.clear();
    this.rootPrivateCache = null;
    this.rootPublicCache = null;
    this.rootVaultMacCache = null;
  }
}

const singleton = new KeyManager();
singleton.KeyManager = KeyManager;
module.exports = singleton;
