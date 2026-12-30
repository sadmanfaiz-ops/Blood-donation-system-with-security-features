require('dotenv').config();

// Plaintext compatibility is opt-in for the one-time migration process only.
// Existing encrypted Version 2 records can be upgraded without this flag.
const allowLegacyPlaintext = process.argv.includes('--allow-legacy-plaintext');
process.env.BLOODCARE_ALLOW_LEGACY_PLAINTEXT = allowLegacyPlaintext ? '1' : '0';

const mongoose = require('mongoose');
const keyManager = require('../security/keyManager');
const models = [
  require('../models/User'),
  require('../models/Donor'),
  require('../models/BloodRequest'),
  require('../models/DonationRecord'),
  require('../models/Analytics')
];

const sensitiveIndexes = {
  users: ['name', 'email', 'bloodGroup', 'phone', 'location', 'role', 'isDonor', 'isRecipient', 'status', 'lastLoginAt', 'donationCount', 'totalRequests'],
  donors: ['name', 'bloodGroup', 'location', 'phone', 'availability', 'availabilityStatus', 'status', 'coordinates', 'latitude', 'longitude'],
  bloodrequests: ['bloodGroup', 'quantityRequired', 'hospitalName', 'location', 'urgencyLevel', 'description', 'status', 'neededBefore'],
  donationrecords: ['donationDate', 'units', 'location', 'notes'],
  analytics: ['metadata', 'ipAddress']
};

async function removeLegacySensitiveIndexes() {
  for (const [collectionName, fields] of Object.entries(sensitiveIndexes)) {
    const collection = mongoose.connection.collection(collectionName);
    let indexes = [];
    try { indexes = await collection.indexes(); } catch { continue; }
    for (const index of indexes) {
      if (index.name === '_id_') continue;
      const indexedFields = Object.keys(index.key || {});
      if (indexedFields.some(field => fields.includes(field))) {
        await collection.dropIndex(index.name);
        console.log(`Dropped legacy index ${collectionName}.${index.name}`);
      }
    }
  }
}

(async () => {
  try {
    if (!process.argv.includes('--confirm')) {
      throw new Error('This migration modifies stored data. Back up MongoDB first, then run: npm run migrate:encrypted -- --confirm. For an original plaintext legacy database only, add --allow-legacy-plaintext.');
    }
    keyManager.initialize();
    await mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/blood_donation_db');
    await removeLegacySensitiveIndexes();

    const result = {};
    for (const Model of models) {
      const docs = await Model.find({});
      let migrated = 0;
      for (const doc of docs) {
        await doc.save();
        migrated++;
      }
      await Model.createIndexes();
      result[Model.modelName] = migrated;
    }
    console.log('Encrypted storage migration completed:', JSON.stringify(result, null, 2));
    console.log('Restart the application normally; legacy plaintext migration mode is not enabled there.');
    if (allowLegacyPlaintext) console.warn('Legacy plaintext compatibility was explicitly enabled for this migration process only.');
  } catch (error) {
    console.error('[MIGRATION] Failed:', error.message);
    process.exitCode = 1;
  } finally {
    await mongoose.disconnect();
  }
})();
