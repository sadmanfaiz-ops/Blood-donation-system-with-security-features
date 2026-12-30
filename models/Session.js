'use strict';

const mongoose = require('mongoose');
const { hmacSha256, verifyHmac } = require('../security/integrity');

const sessionSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  jtiHash: { type: String, required: true, unique: true },
  sessionMac: { type: String, required: true },
  userAgentHash: { type: String },
  expiresAt: { type: Date, required: true, index: true },
  revokedAt: { type: Date, default: null }
}, { timestamps: true });

function sessionFields(session) {
  return {
    userId: String(session.userId),
    jtiHash: session.jtiHash,
    expiresAt: session.expiresAt?.toISOString(),
    userAgentHash: session.userAgentHash || null,
    revokedAt: session.revokedAt ? session.revokedAt.toISOString() : null
  };
}

function verifySessionDocument(session) {
  if (!verifyHmac(process.env.INTEGRITY_SECRET, sessionFields(session), session.sessionMac)) {
    throw new Error(`Session integrity verification failed for ${session._id}`);
  }
}

sessionSchema.pre('validate', function () {
  this.sessionMac = hmacSha256(
    process.env.INTEGRITY_SECRET,
    sessionFields(this)
  );
});

// Any document loaded from MongoDB is authenticated before application code can mutate it.
sessionSchema.post('init', function(doc) {
  verifySessionDocument(doc);
});

sessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model('Session', sessionSchema);
