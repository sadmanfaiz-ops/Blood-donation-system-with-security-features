const { encryptValue, decryptValue, makeBlindIndex, signRecord, verifyRecord } = require('./cryptoService');

function isPacket(value) {
  return !!(value && typeof value === 'object' && value.__encrypted === true &&
    typeof value.algorithm === 'string' && typeof value.keyVersion === 'string' && value.payload);
}

function canonical(value) {
  if (value === null || value === undefined) return value;
  if (value instanceof Date) return value.toISOString();
  if (Buffer.isBuffer(value)) return { $buffer: value.toString('base64') };
  if (value && typeof value.toHexString === 'function') return value.toHexString();
  if (value && value._id && typeof value._id.toString === 'function') return String(value._id);
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      const item = value[key];
      if (item !== undefined) out[key] = canonical(item);
    }
    return out;
  }
  return value;
}

function signedFields(doc, fieldNames, integrityFields, indexFields, version = 1) {
  const signed = {};
  if (version === 1) {
    // Legacy Version 2 signature format retained only to authenticate existing records
    // before the explicit migration upgrades them to integrity format 2.
    for (const field of fieldNames) signed[field] = canonical(doc.get(field));
    for (const field of integrityFields) signed[field] = canonical(doc.get(field));
    for (const index of Object.values(indexFields)) signed[index] = canonical(doc.get(index));
    return signed;
  }

  if (version !== 2) throw new Error(`Unsupported encrypted-document integrity version: ${version}`);
  const addPresentValue = field => {
    const value = doc.get(field);
    signed[field] = { present: value !== undefined, value: canonical(value) };
  };
  for (const field of fieldNames) addPresentValue(field);
  for (const field of integrityFields) addPresentValue(field);
  for (const index of Object.values(indexFields)) addPresentValue(index);
  signed.integrityVersion = 2;
  return signed;
}

function verifyDocument(doc, options, schema) {
  const fields = options.fields || {};
  const fieldNames = Object.keys(fields);
  const indexFields = options.indexes || {};
  const integrityFields = options.integrityFields || [];
  const mac = doc.get('integrityMac');
  const storedIntegrityVersion = doc.get('integrityVersion');
  const integrityVersion = storedIntegrityVersion === undefined || storedIntegrityVersion === null
    ? 1
    : storedIntegrityVersion;
  const migrationMode = process.env.BLOODCARE_ALLOW_LEGACY_PLAINTEXT === '1';
  const collection = doc.constructor?.collection?.name || schema?.options?.collection || 'record';
  const recordId = String(doc._id);

  if (![1, 2].includes(integrityVersion)) {
    throw new Error(`Unsupported integrity version ${integrityVersion} for ${collection} ${recordId}`);
  }
  const signed = signedFields(doc, fieldNames, integrityFields, indexFields, integrityVersion);

  if (!mac) {
    const hasAlreadyEncryptedField = fieldNames.some(field => isPacket(doc.get(field)));
    if (!migrationMode || hasAlreadyEncryptedField || integrityVersion === 2) {
      throw new Error(`Missing HMAC integrity tag for ${collection} ${recordId}`);
    }
  } else if (!verifyRecord(doc._id, signed, mac)) {
    throw new Error(`HMAC integrity verification failed for ${collection} ${recordId}`);
  }

  for (const field of fieldNames) {
    const value = doc.get(field);
    const required = !!schema?.path(field)?.isRequired;
    if (value === undefined || value === null) {
      if (required && !migrationMode) throw new Error(`Required encrypted field ${field} is missing in ${collection} ${recordId}`);
      continue;
    }
    if (!isPacket(value)) {
      if (!migrationMode) throw new Error(`Encrypted field ${field} is stored as plaintext in ${collection} ${recordId}`);
      continue;
    }
    doc.set(field, decryptValue(value));
  }
  return true;
}

function installEncryptedSchema(schema, options) {
  const fields = options.fields || {};
  const fieldNames = Object.keys(fields);
  const indexFields = options.indexes || {};
  const integrityFields = options.integrityFields || [];

  schema.add({ integrityMac: { type: String, select: true, required: false }, integrityVersion: { type: Number, select: true, required: false } });
  for (const index of Object.values(indexFields)) {
    if (!schema.path(index)) schema.add({ [index]: { type: String, select: true } });
  }

  schema.pre('save', function () {
  const plainValues = {};

  for (const field of fieldNames) {
    plainValues[field] = this.get(field);
  }

  for (const [field, index] of Object.entries(indexFields)) {
    const value = plainValues[field];

    if (value !== undefined && value !== null && !isPacket(value)) {
      this.set(index, makeBlindIndex(field, value));
    }
  }

  for (const [field, algorithm] of Object.entries(fields)) {
    const value = plainValues[field];

    if (value !== undefined && value !== null) {
      if (isPacket(value)) {
        throw new Error(`Raw encrypted packet input is not accepted for ${field}`);
      }

      this.set(field, encryptValue(value, algorithm));
    }
  }

  this.integrityVersion = 2;

  const signed = signedFields(
    this,
    fieldNames,
    integrityFields,
    indexFields,
    2
  );

  this.integrityMac = signRecord(this._id, signed);
});

  function verifyAndDecrypt(doc) {
    try {
      verifyDocument(doc, options, schema);
    } catch (error) {
      const collection = doc.constructor?.collection?.name || schema.options.collection || 'record';
      const recordId = String(doc._id);
      console.error(`[SECURITY] ${error.message}`);
      if (doc.constructor?.modelName !== 'Analytics' && process.env.BLOODCARE_DISABLE_SECURITY_EVENT_LOG !== '1') {
        setImmediate(async () => {
          try {
            const Analytics = require('../models/Analytics');
            await Analytics.create({
              eventType: 'INTEGRITY_FAILURE',
              metadata: { collection, recordId, reason: error.message.slice(0, 180) }
            });
          } catch (logError) {
            console.error('[SECURITY] Could not persist integrity-failure event:', logError.message);
          }
        });
      }
      throw error;
    }
  }

  schema.post('init', function(doc) { verifyAndDecrypt(doc); });
  schema.post('save', function(doc) { verifyAndDecrypt(doc); });

  // Query updates bypass document save middleware and would store plaintext.
  for (const operation of ['updateOne', 'updateMany', 'findOneAndUpdate', 'replaceOne', 'findOneAndReplace']) {
    schema.pre(operation, async function() {
      throw new Error(`Direct ${operation} is disabled for encrypted records. Load the document, edit it, and call save().`);
    });
  }
  schema.pre('insertMany', function () {
    throw new Error(
      'insertMany is disabled for encrypted records. Create and save documents individually.'
    );
  });

  schema.set('toJSON', {
    transform(_doc, ret) {
      delete ret.integrityMac;
      delete ret.integrityVersion;
      for (const index of Object.values(indexFields)) delete ret[index];
      return ret;
    }
  });
  schema.set('toObject', {
    transform(_doc, ret) {
      delete ret.integrityMac;
      delete ret.integrityVersion;
      for (const index of Object.values(indexFields)) delete ret[index];
      return ret;
    }
  });
}

installEncryptedSchema.isPacket = isPacket;
installEncryptedSchema.canonical = canonical;
installEncryptedSchema.verifyDocument = verifyDocument;
installEncryptedSchema.signedFields = signedFields;
module.exports = installEncryptedSchema;
