const assert = require('assert');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const securityDir = path.join(root, 'security');
const frontendDir = path.join(root, 'frontend');

function walk(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...walk(full));
    else files.push(full);
  }
  return files;
}

const securitySources = walk(securityDir).filter(file => file.endsWith('.js'));
const securityText = securitySources.map(file => fs.readFileSync(file, 'utf8')).join('\n');
const allFirstPartySources = walk(root).filter(file => /\.(js|html)$/.test(file) && !file.includes(`${path.sep}node_modules${path.sep}`));
const allSourceText = allFirstPartySources.map(file => fs.readFileSync(file, 'utf8')).join('\n');
const forbiddenEncryptionApis = [
  /createCipheriv\s*\(/i,
  /createDecipheriv\s*\(/i,
  /createCipher\s*\(/i,
  /createDecipher\s*\(/i,
  /\bAES-(?:128|192|256)\b/i,
  /\bChaCha20\b/i,
  /\bDES(?:-EDE)?\b/i
];
for (const pattern of forbiddenEncryptionApis) {
  assert(!pattern.test(allSourceText), `Symmetric encryption API/algorithm is forbidden by the lab guideline: ${pattern}`);
}

assert(securityText.includes('RSA-OAEP-SHA256-BIGINT'), 'RSA implementation must be included');
assert(securityText.includes('ECC-ELGAMAL-SECP256K1-BIGINT'), 'ECC-ElGamal implementation must be included');
assert(securityText.includes('Missing HMAC integrity tag'), 'Missing MACs must be rejected');
assert(securityText.includes('stored as plaintext'), 'Plaintext sensitive fields must be rejected');
assert(securityText.includes('BLOODCARE_ALLOW_LEGACY_PLAINTEXT'), 'Legacy plaintext must be allowed only in explicit migration mode');

const keyManagerText = fs.readFileSync(path.join(securityDir, 'keyManager.js'), 'utf8');
assert(keyManagerText.includes('encryptedRootPrivate'), 'Root private key must be encrypted at rest');
assert(keyManagerText.includes('ecc.encrypt'), 'Root private key must be wrapped with ECC-ElGamal');
assert(keyManagerText.includes('wrappedPrivateBundle'), 'Operational private key bundles must be wrapped');
assert(keyManagerText.includes('0o700') && keyManagerText.includes('0o600'), 'Key vault permissions must be restricted');

const authText = fs.readFileSync(path.join(root, 'middleware/auth.js'), 'utf8');
assert(authText.includes("readCookie(req, 'bloodcare_session')"), 'Authentication must use the HttpOnly cookie');
assert(!authText.includes('req.headers.authorization'), 'Bearer/localStorage tokens must not be accepted');

const sessionText = fs.readFileSync(path.join(root, 'models/Session.js'), 'utf8');
assert(sessionText.includes('sessionMac') && sessionText.includes('revokedAt'), 'Session metadata and revocation must be integrity protected');
const otpText = fs.readFileSync(path.join(root, 'models/OtpChallenge.js'), 'utf8');
assert(otpText.includes('challengeMac') && otpText.includes('optimisticConcurrency'), 'OTP challenges must be integrity protected and replay-safe');

const userModel = fs.readFileSync(path.join(root, 'models/User.js'), 'utf8');
const donorModel = fs.readFileSync(path.join(root, 'models/Donor.js'), 'utf8');
const requestModel = fs.readFileSync(path.join(root, 'models/BloodRequest.js'), 'utf8');
const donationModel = fs.readFileSync(path.join(root, 'models/DonationRecord.js'), 'utf8');
assert(userModel.includes("bloodGroup:'ECC'") && userModel.includes("email:'RSA'") && userModel.includes("role:'RSA'"), 'User identity/account fields must use RSA and blood group ECC');
assert(donorModel.includes("status:'ECC'") && donorModel.includes("bloodGroup:'ECC'"), 'Donor records/status must use ECC');
assert(donorModel.includes("coordinates:'ECC'"), 'Donor coordinates must be encrypted with ECC');
assert(!donorModel.includes('2dsphere'), 'Encrypted donor coordinates must not have a MongoDB geospatial index');
assert(requestModel.includes("status:'ECC'") && requestModel.includes("hospitalName:'ECC'"), 'Blood request contents/status must use ECC');
assert(donationModel.includes("donationDate:'ECC'") && donationModel.includes("location:'ECC'"), 'Donation details must use ECC');

const frontFiles = walk(frontendDir).filter(file => /\.(html|js)$/.test(file));
let frontendText = '';
for (const file of frontFiles) {
  const text = fs.readFileSync(file, 'utf8');
  frontendText += text + '\n';
  assert(!text.includes('localStorage'), `Persistent localStorage usage remains in ${path.relative(root, file)}`);
}
assert(!/sessionStorage\.setItem\(['\"]user['\"]/.test(frontendText), 'Personal profile data must not be cached in sessionStorage');
console.log('PASS source audit: asymmetric-only encryption, fail-closed integrity, encrypted key vault, cookie-only auth and no localStorage token/profile cache');

// CSE447 v2 regression checks for the previously identified frontend/backend gaps.
const requestPage = fs.readFileSync(path.join(frontendDir, 'requests.html'), 'utf8');
const donorPage = fs.readFileSync(path.join(frontendDir, 'donors.html'), 'utf8');
const adminPage = fs.readFileSync(path.join(frontendDir, 'admin.html'), 'utf8');
const requestRoutes = fs.readFileSync(path.join(root, 'routes/requestRoutes.js'), 'utf8');
const requestPolicyText = fs.readFileSync(path.join(securityDir, 'requestPolicy.js'), 'utf8');
const donorRoutes = fs.readFileSync(path.join(root, 'routes/donorRoutes.js'), 'utf8');
const loginPage = fs.readFileSync(path.join(frontendDir, 'login.html'), 'utf8');

assert(requestPage.includes('data-action="edit"'), 'Recipient request UI must expose Edit for pending requests');
assert(requestPage.includes('Save Request Changes'), 'Recipient request UI must submit edited request details');
assert(!requestPage.includes('data-action="fulfilled"'), 'Recipients must not mark their own requests fulfilled; admin controls fulfillment');
assert(requestPolicyText.includes('currentStatus !=='), 'Recipient edits/cancellations must be limited to pending requests');
assert(requestPolicyText.includes('Only pending requests can be edited'), 'Policy must explain pending-only request edit restriction');

assert(donorPage.includes('value="Donated Recently"'), 'Donor availability UI value must match the backend enum');
assert(!donorPage.includes('value="Recently Donated"'), 'Legacy mismatched donor availability value must be removed');
assert(donorRoutes.includes("resolvedAvailabilityStatus==='Available'"), 'Donor availability boolean must match selected availability status');
assert(donorRoutes.includes("donor.availability=req.body.availabilityStatus==='Available'"), 'Donor availability updates must keep boolean/status in sync');

assert(adminPage.includes("status:'Rejected'"), 'Admin reject-donor action must use the Rejected donor status');
assert(adminPage.includes('function fulfillRequest'), 'Admin must be able to mark approved blood requests fulfilled');
assert(adminPage.includes('if(!response.ok) throw new Error(`${label} request failed'), 'Admin dashboard must not treat failed API responses as empty lists');
assert(adminPage.includes('Data unavailable'), 'Admin dashboard must show an explicit unavailable state when data APIs fail');

const frontendAuthSources = walk(frontendDir)
  .filter(file => /\.(js|html)$/.test(file))
  .map(file => fs.readFileSync(file, 'utf8'))
  .join('\n');
assert(!/sessionStorage\.(?:getItem|setItem)\(['"]token['"]/.test(frontendAuthSources), 'Frontend must not store or require an authentication token in sessionStorage');
assert(!/Authorization\s*:/.test(frontendAuthSources), 'Frontend must not send bearer Authorization headers; use the HttpOnly cookie');
assert(loginPage.includes('verify-otp'), 'Login page must require OTP verification');
console.log('PASS Version 3 regression audit: cookie-only frontend, request edit, pending-only request updates, donor availability consistency and admin donor/request status actions');

assert(requestPolicyText.includes('ADMIN_TRANSITIONS'), 'Request status transitions must use an explicit policy');
assert(requestPolicyText.includes("currentStatus !== 'Pending'"), 'Recipient status changes must be pending-only');
assert(requestPolicyText.includes("nextStatus !== 'Cancelled'"), 'Recipients must only cancel their own requests');
assert(requestPolicyText.includes('Fulfilled: Object.freeze([])'), 'Fulfilled requests must be terminal');

assert(keyManagerText.includes('this._verifySigned(record, `Key version ${normalizedVersion}`)'), 'Every key version file must require a valid HMAC');
assert(keyManagerText.includes("this._verifySigned(active, 'Active key pointer')"), 'Active key pointer must require a valid HMAC');
assert(!keyManagerText.includes('if (record.mac) this._verifySigned'), 'Missing key metadata MACs must never trigger silent auto-repair');
assert(!keyManagerText.includes('if (!active.mac)'), 'Missing active pointer MACs must never be silently re-signed');
assert(keyManagerText.includes('this.rootVaultMacCache === record.mac'), 'Root-vault cache must be keyed by the verified on-disk MAC');

assert(requestRoutes.includes('canChangeRequestStatus'), 'Every request status endpoint must share the central transition policy');
assert(requestRoutes.includes('router.put(\'/:id/status\', auth, changeRequestStatus)'), 'PUT status route must share the status policy');
assert(requestRoutes.includes('router.patch(\'/:id/status\', auth, changeRequestStatus)'), 'PATCH status route must share the status policy');
assert(requestRoutes.includes('Use the request status endpoint to change status'), 'Request edits must not bypass status transition validation');



const encryptedSchemaText = fs.readFileSync(path.join(securityDir, 'encryptedSchema.js'), 'utf8');
assert(encryptedSchemaText.includes('required: false'), 'Integrity MAC must be generated before persistence without failing Mongoose pre-validation');
assert(encryptedSchemaText.includes('schema.pre(\'save\''), 'Encryption and integrity MAC must be applied before database save');
assert(encryptedSchemaText.includes('this.integrityMac = signRecord'), 'Encrypted document integrity MAC must be generated on save');

const sessionModelText = fs.readFileSync(path.join(root, 'models/Session.js'), 'utf8');
const otpModelText = fs.readFileSync(path.join(root, 'models/OtpChallenge.js'), 'utf8');
assert(sessionModelText.includes("sessionSchema.post('init'"), 'Session documents must be integrity-verified immediately on load');
assert(otpModelText.includes("otpChallengeSchema.post('init'"), 'OTP challenge documents must be integrity-verified immediately on load');

const profilePageText = fs.readFileSync(path.join(frontendDir, 'profile.html'), 'utf8');
const donationRouteText = fs.readFileSync(path.join(root, 'routes/donationRoutes.js'), 'utf8');
const authRouteText = fs.readFileSync(path.join(root, 'routes/authRoutes.js'), 'utf8');
assert(authRouteText.includes("const loginLimit = rateLimit({ windowMs: 60 * 1000, max: 10, message: 'Too many login attempts. Try again in 1 minute.' });"),
  'Login rate-limit window and retry message must both be one minute');
assert(!authRouteText.includes('developmentOtp'), 'Login API must never return a development OTP');
assert(!loginPage.includes('developmentOtp'), 'Login page must never display an OTP from the API');
assert(authRouteText.includes('if (!delivered)'), 'Login must fail closed when SMTP delivery fails');
assert(profilePageText.includes('profileBloodGroup'), 'Profile editor must expose blood-group editing');
assert(profilePageText.includes('originalProfileEmail'), 'Unchanged prefilled email must not trigger email-change password validation');
assert(profilePageText.includes("availability: availabilityStatus === 'Available'"), 'Donor registration must derive boolean availability from status');
assert(requestPage.includes('/status'), 'Recipient cancellation must use the shared request status endpoint');
assert(donationRouteText.includes("donor.availabilityStatus = 'Donated Recently'"), 'Donation entry must update donor availability status');
assert(donationRouteText.includes('donor.lastDonationDate'), 'Donation entry must synchronize last donation date');
assert(authRouteText.includes('getCoordinatesByRegion'), 'Profile location changes must synchronize donor map coordinates');
assert(donorRoutes.includes('existing?.coordinates'), 'Partial donor updates must preserve existing coordinates');
assert(donorRoutes.includes('existing?.lastDonationDate'), 'Partial donor updates must preserve last donation date');

const setupScriptText = fs.readFileSync(path.join(root, 'scripts/setup.js'), 'utf8');
assert(setupScriptText.includes('keyMaterialExists'), 'Setup must detect any existing key material before generating replacement secrets');
assert(setupScriptText.includes('matching .env and .keys backup'), 'Setup must refuse to regenerate secrets when key material is incomplete');

const bloodRequestModelText = fs.readFileSync(path.join(root, 'models/BloodRequest.js'), 'utf8');
assert(bloodRequestModelText.includes('optimisticConcurrency:true'), 'Request state updates must reject concurrent stale writes');
assert(requestRoutes.includes("error.name === 'VersionError'"), 'Request route must return conflict for concurrent updates');

assert(encryptedSchemaText.includes('integrityVersion: { type: Number'), 'Encrypted documents must store an integrity format version');
assert(encryptedSchemaText.includes('present: value !== undefined'), 'Version 2 HMAC must authenticate field presence, including optional fields');
assert(encryptedSchemaText.includes('hasAlreadyEncryptedField'), 'Migration mode must not silently re-sign encrypted records missing their MAC');
const verifierText = fs.readFileSync(path.join(root, 'scripts/verify-encrypted-storage.js'), 'utf8');
assert(verifierText.includes('raw.integrityVersion !== 2'), 'Storage verifier must require current integrity format');

const migrationScriptText = fs.readFileSync(path.join(root, 'scripts/migrate-encrypted-data.js'), 'utf8');
assert(migrationScriptText.includes("process.argv.includes('--allow-legacy-plaintext')"), 'Legacy plaintext migration must require explicit opt-in');
assert(migrationScriptText.includes("allowLegacyPlaintext ? '1' : '0'"), 'Migration process must not enable plaintext compatibility by default');

const analyticsPageText = fs.readFileSync(path.join(frontendDir, 'analytics.html'), 'utf8');
assert(analyticsPageText.includes('function escapeHtml'), 'Analytics page must escape user-controlled values');
assert(analyticsPageText.includes("document.getElementById('error').textContent"), 'Analytics errors must not be inserted as HTML');
assert(donationRouteText.includes('synchronizeDonationSummary'), 'Donation records must synchronize donor summary data');
assert(donationRouteText.includes('records.length'), 'Donation count must be derived from the donation history');
