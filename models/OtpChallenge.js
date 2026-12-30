'use strict';

const mongoose = require('mongoose');
const { hmacSha256, verifyHmac } = require('../security/integrity');

const otpChallengeSchema = new mongoose.Schema({
  challengeIdHash: { type: String, required: true, unique: true, index: true },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  otpMac: { type: String, required: true },
  challengeMac: { type: String, required: true },
  attempts: { type: Number, default: 0, min: 0, max: 5 },
  expiresAt: { type: Date, required: true },
  consumedAt: { type: Date, default: null },
  ipHash: { type: String }
}, { timestamps: true, optimisticConcurrency: true });

function challengeFields(challenge) {
  return {
    challengeIdHash: challenge.challengeIdHash,
    userId: String(challenge.userId),
    otpMac: challenge.otpMac,
    expiresAt: challenge.expiresAt?.toISOString(),
    attempts: challenge.attempts,
    consumedAt: challenge.consumedAt ? challenge.consumedAt.toISOString() : null,
    ipHash: challenge.ipHash || null
  };
}

function verifyChallengeDocument(challenge) {
  if (!verifyHmac(process.env.OTP_SECRET, challengeFields(challenge), challenge.challengeMac)) {
    throw new Error(`OTP challenge integrity verification failed for ${challenge._id}`);
  }
}

otpChallengeSchema.pre('validate', function () {
  this.challengeMac = hmacSha256(
    process.env.OTP_SECRET,
    challengeFields(this)
  );
});

// Challenge records are checked immediately when loaded, before attempts/consumption can be changed.
otpChallengeSchema.post('init', function(doc) {
  verifyChallengeDocument(doc);
});

otpChallengeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model('OtpChallenge', otpChallengeSchema);
