require('dotenv').config();

const mongoose = require('mongoose');
const Donor = require('../models/Donor');

async function main() {
  try {
    await mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/blood_donation_db');
    const collection = mongoose.connection.collection(Donor.collection.collectionName);
    const indexes = await collection.listIndexes().toArray();
    const legacyIndexes = indexes.filter(index =>
      Object.keys(index.key || {}).length === 1 &&
      index.key.coordinates === '2dsphere'
    );

    if (legacyIndexes.length > 1) {
      throw new Error('Multiple legacy coordinate geospatial indexes found; inspect donor indexes before changing them.');
    }
    if (legacyIndexes.length === 0) {
      console.log('No legacy donor coordinate geospatial index found; no change made.');
      return;
    }

    await collection.dropIndex(legacyIndexes[0].name);
    console.log('Removed the obsolete donor coordinate geospatial index. Donor documents were not changed.');
  } catch (error) {
    console.error('[DONOR INDEX] Unable to remove obsolete geospatial index:', error.message);
    process.exitCode = 1;
  } finally {
    await mongoose.disconnect();
  }
}

main();
