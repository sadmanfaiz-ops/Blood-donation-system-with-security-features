const express = require('express');
const keyManager = require('../security/keyManager');
const { auth, requireRole } = require('../middleware/auth');
const User = require('../models/User');
const Donor = require('../models/Donor');
const BloodRequest = require('../models/BloodRequest');
const DonationRecord = require('../models/DonationRecord');
const Analytics = require('../models/Analytics');
const Session = require('../models/Session');
const { logEvent } = require('../utils/analyticsService');

const router = express.Router();

async function reEncryptAll() {
  const models = [User, Donor, BloodRequest, DonationRecord, Analytics];
  const summary = {};
  for (const Model of models) {
    const documents = await Model.find({});
    let reEncrypted = 0;
    for (const document of documents) {
      await document.save();
      reEncrypted++;
    }
    summary[Model.modelName] = reEncrypted;
  }
  return summary;
}

router.get('/public-keys', auth, (_req, res) => {
  return res.json({ message: 'Current public encryption keys', keys: keyManager.getPublicKeys() });
});

router.get('/keys/status', auth, requireRole('admin'), (_req, res) => {
  const bundle = keyManager.getActive();
  return res.json({
    activeVersion: bundle.version,
    createdAt: bundle.createdAt,
    availableVersions: keyManager.listVersions(),
    privateKeysStoredOutsideMongoDB: true,
    rootPrivateKeyEncryptedAtRest: true,
    rootKeyUnlock: 'ECC-ElGamal protected by a PBKDF2-derived passphrase key',
    algorithms: ['RSA-OAEP-SHA256-BIGINT', 'ECC-ElGamal-secp256k1-BIGINT'],
    symmetricEncryptionUsed: false
  });
});

router.post('/keys/rotate', auth, requireRole('admin'), async (req, res) => {
  try {
    const bundle = keyManager.rotate();
    const reEncrypted = await reEncryptAll();
    await logEvent('KEY_ROTATED', {
      userId: req.user._id,
      metadata: { newVersion: bundle.version, reEncrypted }
    });
    return res.json({
      message: 'Keys rotated and encrypted records re-encrypted with the new key version.',
      activeVersion: bundle.version,
      reEncrypted,
      publicKeys: { rsa: bundle.rsa.publicKey, ecc: bundle.ecc.publicKey }
    });
  } catch (error) {
    return res.status(500).json({
      message: 'Key rotation did not complete. Previous key versions were retained; inspect the error before retrying.',
      details: error.message
    });
  }
});

router.post('/keys/re-encrypt', auth, requireRole('admin'), async (_req, res) => {
  try {
    const reEncrypted = await reEncryptAll();
    return res.json({ message: 'Encrypted records were re-encrypted with the active key version.', reEncrypted });
  } catch (error) {
    return res.status(500).json({ message: 'Re-encryption failed', details: error.message });
  }
});

router.get('/sessions', auth, requireRole('admin'), async (_req, res) => {
  const sessions = await Session.find({
    revokedAt: null,
    expiresAt: { $gt: new Date() }
  }).populate('userId').sort('-createdAt').limit(100);

  return res.json(sessions.map(session => ({
    id: session._id,
    user: session.userId ? {
      id: session.userId._id,
      name: session.userId.name,
      email: session.userId.email,
      role: session.userId.role
    } : null,
    createdAt: session.createdAt,
    expiresAt: session.expiresAt
  })));
});

router.post('/sessions/:id/revoke', auth, requireRole('admin'), async (req, res) => {
  const session = await Session.findById(req.params.id);
  if (!session) return res.status(404).json({ message: 'Session not found' });
  session.revokedAt = new Date();
  await session.save();
  await logEvent('SESSION_REVOKED', {
    userId: req.user._id,
    metadata: { targetUserId: String(session.userId), reason: 'admin-revocation' }
  });
  return res.json({ message: 'Session revoked' });
});

router.post('/sessions/revoke-user/:userId', auth, requireRole('admin'), async (req, res) => {
  const sessions = await Session.find({ userId: req.params.userId, revokedAt: null });
  for (const session of sessions) {
    session.revokedAt = new Date();
    await session.save();
  }
  await logEvent('SESSION_REVOKED', {
    userId: req.user._id,
    metadata: { targetUserId: req.params.userId, reason: 'admin-revocation-all' }
  });
  return res.json({ message: 'User sessions revoked', modified: sessions.length });
});

router.get('/events', auth, requireRole('admin'), async (_req, res) => {
  const types = [
    'LOGIN_FAILED', 'OTP_SENT', 'OTP_VERIFIED', 'OTP_FAILED', 'USER_LOGIN', 'SESSION_CREATED',
    'SESSION_REVOKED', 'PASSWORD_CHANGED', 'KEY_ROTATED', 'INTEGRITY_FAILURE'
  ];
  const events = await Analytics.find({ eventType: { $in: types } })
    .sort('-timestamp').limit(50).populate('userId');
  return res.json(events);
});

router.get('/overview', auth, requireRole('admin'), async (_req, res) => {
  const [users, donors, requests, activeSessions] = await Promise.all([
    User.countDocuments(),
    Donor.countDocuments(),
    BloodRequest.countDocuments(),
    Session.countDocuments({ revokedAt: null, expiresAt: { $gt: new Date() } })
  ]);
  const bundle = keyManager.getActive();
  return res.json({
    users,
    donors,
    requests,
    activeSessions,
    keyVersion: bundle.version,
    keyVersions: keyManager.listVersions().length,
    integrity: 'HMAC-SHA256 is verified when encrypted records are loaded; missing tags and plaintext fields are rejected.'
  });
});

module.exports = router;
