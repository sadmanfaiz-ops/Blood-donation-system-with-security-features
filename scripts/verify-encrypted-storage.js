require('dotenv').config();

const fs = require('fs');
const mongoose = require('mongoose');
const keyManager = require('../security/keyManager');
const { verifyHmac } = require('../security/integrity');
const Session = require('../models/Session');
const OtpChallenge = require('../models/OtpChallenge');
const models = [
  { Model: require('../models/User'), fields: ['name','email','bloodGroup','phone','location','role','isDonor','isRecipient','status','lastLoginAt','donationCount','totalRequests'] },
  { Model: require('../models/Donor'), fields: ['name','bloodGroup','location','phone','availability','availabilityStatus','status','lastDonationDate','coordinates','latitude','longitude'] },
  { Model: require('../models/BloodRequest'), fields: ['bloodGroup','quantityRequired','hospitalName','location','urgencyLevel','description','status','neededBefore'] },
  { Model: require('../models/DonationRecord'), fields: ['donationDate','units','location','notes'] },
  { Model: require('../models/Analytics'), fields: ['metadata','ipAddress'] }
];

function isEncryptedPacket(value) {
  return !!(value && typeof value === 'object' && value.__encrypted === true &&
    ['RSA','ECC'].includes(value.algorithm) && typeof value.keyVersion === 'string' && value.payload);
}

(async () => {
  let failures = 0;
  try {
    keyManager.getActive(); // verifies the root vault, active pointer and current key version
    const rootVaultPath = keyManager._rootVaultPath();
    if (!fs.existsSync(rootVaultPath)) throw new Error('Encrypted root key vault is missing');
    if (fs.existsSync(keyManager._legacyRootPrivatePath())) throw new Error('Plaintext legacy root-private.json still exists');

    await mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/blood_donation_db');
    const report = {};

    for (const { Model, fields } of models) {
      const documents = await Model.find({}); // triggers fail-closed HMAC verification and decryption hooks
      const collection = mongoose.connection.collection(Model.collection.collectionName);
      const rawDocuments = await collection.find({}).toArray();
      let count = 0;
      for (const raw of rawDocuments) {
        count++;
        if (typeof raw.integrityMac !== 'string' || raw.integrityMac.length !== 64) {
          failures++;
          console.error(`[FAIL] ${Model.modelName} ${raw._id}: missing/invalid integrityMac`);
        }
        if (raw.integrityVersion !== 2) {
          failures++;
          console.error(`[FAIL] ${Model.modelName} ${raw._id}: integrityVersion is not 2; run the documented encrypted-data migration after a backup`);
        }
        for (const field of fields) {
          const value = raw[field];
          if (value !== undefined && value !== null && !isEncryptedPacket(value)) {
            failures++;
            console.error(`[FAIL] ${Model.modelName} ${raw._id}: ${field} is not an RSA/ECC encrypted packet`);
          }
        }
        if (Model.modelName === 'User') {
          const password = String(raw.password || '');
          if (!password.startsWith('pbkdf2-sha256$') && !/^\$2[aby]\$/.test(password)) {
            failures++;
            console.error(`[FAIL] User ${raw._id}: password is not a recognized salted hash`);
          } else if (/^\$2[aby]\$/.test(password)) {
            console.warn(`[WARN] User ${raw._id}: legacy bcrypt hash will upgrade to PBKDF2 after a successful login`);
          }
        }
      }
      report[Model.modelName] = { documents: count, integrityVerified: documents.length };
    }

    const sessions = await Session.find({});
    for (const session of sessions) {
      const fields = {
        userId: String(session.userId),
        jtiHash: session.jtiHash,
        expiresAt: session.expiresAt.toISOString(),
        userAgentHash: session.userAgentHash || null,
        revokedAt: session.revokedAt ? session.revokedAt.toISOString() : null
      };
      if (!verifyHmac(process.env.INTEGRITY_SECRET, fields, session.sessionMac)) {
        failures++;
        console.error(`[FAIL] Session ${session._id}: session metadata HMAC mismatch`);
      }
    }

    const challenges = await OtpChallenge.find({});
    for (const challenge of challenges) {
      const fields = {
        challengeIdHash: challenge.challengeIdHash,
        userId: String(challenge.userId),
        otpMac: challenge.otpMac,
        expiresAt: challenge.expiresAt.toISOString(),
        attempts: challenge.attempts,
        consumedAt: challenge.consumedAt ? challenge.consumedAt.toISOString() : null,
        ipHash: challenge.ipHash || null
      };
      if (!verifyHmac(process.env.OTP_SECRET, fields, challenge.challengeMac)) {
        failures++;
        console.error(`[FAIL] OTP challenge ${challenge._id}: challenge metadata HMAC mismatch`);
      }
    }

    for (const versionFile of keyManager.listVersions()) {
      const record = JSON.parse(fs.readFileSync(require('path').join(keyManager.directory, versionFile), 'utf8'));
      if (!record.wrappedPrivateBundle || !record.mac) {
        failures++;
        console.error(`[FAIL] ${versionFile}: private bundle is not wrapped or metadata is unsigned`);
      } else {
        keyManager.getVersion(record.version); // verifies metadata HMAC and unwraps the private bundle
      }
    }

    console.log(JSON.stringify({
      status: failures ? 'FAILED' : 'PASSED',
      failures,
      keyVault: 'ECC-ElGamal encrypted root private key outside MongoDB',
      activeKeyVersion: keyManager.getActive().version,
      sessionsChecked: sessions.length,
      otpChallengesChecked: challenges.length,
      collections: report
    }, null, 2));
    if (failures) process.exitCode = 1;
  } catch (error) {
    console.error('[VERIFY] Storage verification failed:', error.message);
    process.exitCode = 1;
  } finally {
    await mongoose.disconnect();
  }
})();
