const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const projectRoot = path.resolve(__dirname, '..');
const envPath = path.join(projectRoot, '.env');

function secret(bytes = 48) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function parseEnv(text) {
  const values = {};
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (match) values[match[1]] = match[2].replace(/^(['"])(.*)\1$/, '$2');
  }
  return values;
}

let text = fs.existsSync(envPath) ? fs.readFileSync(envPath, 'utf8') : '';
const values = parseEnv(text);
const keyDirectory = path.resolve(projectRoot, values.BLOODCARE_KEY_DIR || '.keys');
const rootVaultExists = fs.existsSync(path.join(keyDirectory, 'root-vault.json'));
let existingKeyFiles = [];
try { existingKeyFiles = fs.readdirSync(keyDirectory); } catch {}
const hasActivePointer = fs.existsSync(path.join(keyDirectory, 'active.json'));
const hasVersionFiles = existingKeyFiles.some(name => /^key-v\d+\.json$/.test(name));
const hasLegacyRootFiles = fs.existsSync(path.join(keyDirectory, 'root-private.json')) ||
  fs.existsSync(path.join(keyDirectory, 'root-public.json'));
const keyMaterialExists = rootVaultExists || hasActivePointer || hasVersionFiles || hasLegacyRootFiles;
if (keyMaterialExists && !rootVaultExists) {
  console.error('Key material exists but the encrypted root vault is missing. Do not generate new .env secrets. Restore the matching .env and .keys backup before continuing.');
  process.exit(1);
}
const requiredSecrets = ['JWT_SECRET', 'INTEGRITY_SECRET', 'INDEX_SECRET', 'OTP_SECRET'];
const generated = [];
if (keyMaterialExists && requiredSecrets.some(name => !values[name] || values[name].length < 32)) {
  console.error('An encrypted root key vault already exists, but one or more required secrets are missing. Restore the original .env backup; generating replacement secrets could make encrypted data unrecoverable.');
  process.exit(1);
}

for (const name of requiredSecrets) {
  if (!values[name] || values[name].length < 32 || values[name].startsWith('GENERATE_') ||
      values[name].includes('change-this-secret') || values[name] === 'your_jwt_secret_key_change_in_production') {
    const value = secret();
    const line = new RegExp(`^\\s*${name}\\s*=.*$`, 'm');
    if (line.test(text)) text = text.replace(line, `${name}=${value}`);
    else text += `${text.endsWith('\n') || !text ? '' : '\n'}${name}=${value}\n`;
    values[name] = value;
    generated.push(name);
  }
}

const seenSecrets = new Set();
for (const name of requiredSecrets) {
  if (seenSecrets.has(values[name])) {
    if (keyMaterialExists) {
      console.error(`Duplicate secret ${name} detected while an encrypted root vault exists. Restore the original .env backup.`);
      process.exit(1);
    }
    const value = secret();
    const line = new RegExp(`^\\s*${name}\\s*=.*$`, 'm');
    text = text.replace(line, `${name}=${value}`);
    values[name] = value;
    generated.push(name);
  }
  seenSecrets.add(values[name]);
}

if (!values.KEY_VAULT_PASSPHRASE || values.KEY_VAULT_PASSPHRASE.length < 20 ||
    values.KEY_VAULT_PASSPHRASE.startsWith('GENERATE_')) {
  if (keyMaterialExists) {
    console.error('An encrypted .keys/root-vault.json already exists but KEY_VAULT_PASSPHRASE is missing. Do not generate a new passphrase; restore the original passphrase from your secure backup.');
    process.exit(1);
  }
  const value = secret(64);
  const line = /^\s*KEY_VAULT_PASSPHRASE\s*=.*$/m;
  if (line.test(text)) text = text.replace(line, `KEY_VAULT_PASSPHRASE=${value}`);
  else text += `${text.endsWith('\n') || !text ? '' : '\n'}KEY_VAULT_PASSPHRASE=${value}\n`;
  values.KEY_VAULT_PASSPHRASE = value;
  generated.push('KEY_VAULT_PASSPHRASE');
}

const defaults = {
  MONGODB_URI: 'mongodb://127.0.0.1:27017/blood_donation_db',
  PORT: '1320',
  NODE_ENV: 'development',
  APP_ORIGIN: 'http://localhost:1320',
  TRUST_PROXY: 'false',
  BLOODCARE_KEY_DIR: '.keys',
  SMTP_PORT: '587',
  SMTP_HOST: '',
  SMTP_USER: '',
  SMTP_PASS: '',
  EMAIL_FROM: '',
  ADMIN_NAME: 'System Administrator',
  ADMIN_EMAIL: 'admin@example.com',
  ADMIN_PASSWORD: 'CHANGE-THIS-TO-A-STRONG-12-CHAR-PASSWORD',
  ADMIN_PHONE: '0000000000',
  ADMIN_LOCATION: 'Dhaka'
};
for (const [name, value] of Object.entries(defaults)) {
  if (values[name] === undefined) {
    text += `${text.endsWith('\n') || !text ? '' : '\n'}${name}=${value}\n`;
    values[name] = value;
  }
}

fs.writeFileSync(envPath, text, { mode: 0o600 });
try { fs.chmodSync(envPath, 0o600); } catch {}

console.log(fs.existsSync(envPath) ? 'Local .env configuration is ready.' : 'Created local .env.');
if (generated.length) console.log(`Generated independent security values: ${generated.join(', ')}`);
console.log('Existing MongoDB and SMTP settings were preserved.');
console.log('Next: configure SMTP for email OTP, edit ADMIN_EMAIL and ADMIN_PASSWORD, run npm install, start MongoDB, then npm run create-admin and npm start.');
console.log('Back up .env and .keys securely. Never upload either to GitHub.');
