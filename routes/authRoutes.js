const express = require('express');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const User = require('../models/User');
const Donor = require('../models/Donor');
const { getCoordinatesByRegion } = require('../utils/regionCoordinates');
const Session = require('../models/Session');
const OtpChallenge = require('../models/OtpChallenge');
const { auth, requireRole, JWT_SECRET, sha256 } = require('../middleware/auth');
const { makeBlindIndex } = require('../security/cryptoService');
const { hmacSha256, verifyHmac } = require('../security/integrity');
const { logEvent } = require('../utils/analyticsService');
const { sendEmailNotification } = require('../utils/notifications');
const rateLimit = require('../middleware/rateLimit');

const router = express.Router();
router.use((_req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

const OTP_TTL_MS = 5 * 60 * 1000;
const SESSION_TTL_MS = 2 * 60 * 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;
const OTP_SECRET = process.env.OTP_SECRET;
if (!OTP_SECRET || OTP_SECRET.length < 32) {
  throw new Error('OTP_SECRET must be configured with at least 32 characters. Run "npm run setup".');
}

const registerLimit = rateLimit({ 
  windowMs: 15 * 60 * 1000, 
  max: 5, 
  message: 'Too many registration attempts. Try again in 15 minutes.',
  skip: () => process.env.NODE_ENV === 'development'
});
const loginLimit = rateLimit({ windowMs: 60 * 1000, max: 10, message: 'Too many login attempts. Try again in 1 minute.' });
const otpLimit = rateLimit({ windowMs: 15 * 60 * 1000, max: 10, message: 'Too many verification attempts. Try again in 15 minutes.' });

function safeUser(user) {
  return {
    id: user._id,
    _id: user._id,
    name: user.name,
    email: user.email,
    bloodGroup: user.bloodGroup,
    phone: user.phone,
    location: user.location,
    role: user.role,
    isDonor: user.isDonor,
    isRecipient: user.isRecipient,
    status: user.status
  };
}

function clearSessionCookie(res) {
  res.clearCookie('bloodcare_session', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/'
  });
}

async function revokeUserSessions(userId) {
  const sessions = await Session.find({ userId, revokedAt: null });
  for (const session of sessions) {
    session.revokedAt = new Date();
    await session.save();
  }
}

router.post('/register', registerLimit, async (req, res) => {
  try {
    const { name, email, password, bloodGroup, phone, location, isDonor = false, isRecipient = false } = req.body;
    if (!name || !email || !password || !bloodGroup || !phone || !location) {
      return res.status(400).json({ message: 'All fields are required' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email))) {
      return res.status(400).json({ message: 'Enter a valid email address' });
    }
    if (String(password).length < 8 || String(password).length > 128) {
      return res.status(400).json({ message: 'Password must contain between 8 and 128 characters' });
    }
    if (String(email).length > 254 || String(name).trim().length > 100 || String(phone).trim().length > 30 || String(location).trim().length > 200) {
      return res.status(400).json({ message: 'One or more fields exceed the allowed length' });
    }
    if (!['O+', 'O-', 'A+', 'A-', 'B+', 'B-', 'AB+', 'AB-'].includes(bloodGroup)) {
      return res.status(400).json({ message: 'Invalid blood group' });
    }

    const normalizedEmail = String(email).trim().toLowerCase();
    const emailLookup = makeBlindIndex('email', normalizedEmail);
    if (await User.findOne({ emailLookup })) return res.status(409).json({ message: 'Email already registered' });

    if (typeof isDonor !== 'boolean' || typeof isRecipient !== 'boolean') return res.status(400).json({ message: 'Donor and recipient selections must be boolean values' });
    const donor = isDonor;
    const recipient = isRecipient;
    if (!donor && !recipient) return res.status(400).json({ message: 'Select donor, recipient or both' });

    const user = await User.create({
      name: String(name).trim(),
      email: normalizedEmail,
      password,
      bloodGroup,
      phone: String(phone).trim(),
      location: String(location).trim(),
      isDonor: donor,
      isRecipient: recipient,
      role: donor ? 'donor' : 'recipient'
    });
    await logEvent('USER_SIGNUP', { userId: user._id, metadata: { role: user.role } });
    return res.status(201).json({
      message: 'Registration successful. Please log in and complete email verification.',
      user: safeUser(user)
    });
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ message: 'Email already registered' });
    return res.status(400).json({ message: 'Registration failed', details: error.message });
  }
});

router.post('/login', loginLimit, async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password || String(password).length > 128) return res.status(400).json({ message: 'Valid email and password are required' });

    const normalizedEmail = String(email).trim().toLowerCase();
    const emailLookup = makeBlindIndex('email', normalizedEmail);
    const user = await User.findOne({ emailLookup });

    if (!user || !(await user.matchPassword(password))) {
      await logEvent('LOGIN_FAILED', { metadata: { email: normalizedEmail } });
      return res.status(401).json({ message: 'Invalid email or password' });
    }
    if (user.status !== 'Active') return res.status(403).json({ message: 'Account is inactive' });

    await user.upgradeLegacyPassword(password);

    const otp = String(crypto.randomInt(100000, 1000000));
    const challengeId = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + OTP_TTL_MS);
    await OtpChallenge.create({
      challengeIdHash: sha256(challengeId),
      userId: user._id,
      otpMac: hmacSha256(OTP_SECRET, `${challengeId}:${otp}`),
      expiresAt,
      attempts: 0,
      ipHash: sha256(req.ip || '')
    });

    const delivered = await sendEmailNotification(
      user.email,
      'BloodCare login verification code',
      `Your verification code is ${otp}. It expires in five minutes.`
    );

    if (!delivered) {
      const failedDeliveryChallenge = await OtpChallenge.findOne({ challengeIdHash: sha256(challengeId), consumedAt: null });
      if (failedDeliveryChallenge) {
        failedDeliveryChallenge.consumedAt = new Date();
        await failedDeliveryChallenge.save();
      }
      return res.status(503).json({ message: 'Email verification is unavailable. Configure SMTP or contact the administrator.' });
    }

    await logEvent('OTP_SENT', { userId: user._id, metadata: { delivery: 'email' } });
    return res.json({
      message: 'Verification code sent. Enter the code to complete login.',
      challengeId
    });
  } catch (error) {
    console.error('[AUTH] Unable to start login:', error.message);
    return res.status(500).json({ message: 'Unable to start login' });
  }
});

router.post('/verify-otp', otpLimit, async (req, res) => {
  try {
    const challengeId = String(req.body.challengeId || '');
    const otp = String(req.body.otp || '');
    if (!/^[a-f0-9]{64}$/i.test(challengeId) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ message: 'Enter a valid six-digit verification code' });
    }

    const now = new Date();
    const challenge = await OtpChallenge.findOne({
      challengeIdHash: sha256(challengeId),
      consumedAt: null,
      expiresAt: { $gt: now },
      attempts: { $lt: OTP_MAX_ATTEMPTS }
    });
    if (!challenge) return res.status(401).json({ message: 'OTP challenge expired or unavailable. Log in again.' });

    const challengeMacValid = verifyHmac(OTP_SECRET, {
      challengeIdHash: challenge.challengeIdHash,
      userId: String(challenge.userId),
      otpMac: challenge.otpMac,
      expiresAt: challenge.expiresAt.toISOString(),
      attempts: challenge.attempts,
      consumedAt: challenge.consumedAt ? challenge.consumedAt.toISOString() : null,
      ipHash: challenge.ipHash || null
    }, challenge.challengeMac);
    if (!challengeMacValid) {
      return res.status(401).json({ message: 'Verification challenge integrity check failed. Log in again.' });
    }

    challenge.attempts += 1;
    const validOtp = verifyHmac(OTP_SECRET, `${challengeId}:${otp}`, challenge.otpMac);
    if (!validOtp) {
      if (challenge.attempts >= OTP_MAX_ATTEMPTS) challenge.consumedAt = new Date();
      await challenge.save();
      await logEvent('OTP_FAILED', {
        userId: challenge.userId,
        metadata: { attempts: challenge.attempts }
      });
      return res.status(401).json({ message: 'Incorrect verification code' });
    }

    // Optimistic concurrency plus consumedAt prevents replay or parallel session creation.
    challenge.consumedAt = new Date();
    await challenge.save();

    const user = await User.findById(challenge.userId);
    if (!user || user.status !== 'Active') return res.status(401).json({ message: 'Account unavailable' });

    const jti = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + SESSION_TTL_MS);
    await Session.create({
      userId: user._id,
      jtiHash: sha256(jti),
      expiresAt,
      userAgentHash: sha256(req.get('user-agent') || ''),
      revokedAt: null
    });

    await logEvent('OTP_VERIFIED', { userId: user._id, metadata: { method: 'email-otp' } });
    await logEvent('SESSION_CREATED', { userId: user._id, metadata: { expiresAt: expiresAt.toISOString() } });
    await logEvent('USER_LOGIN', { userId: user._id, metadata: { secondFactor: 'email-otp' } });

    user.lastLoginAt = new Date();
    await user.save();

    const token = jwt.sign(
      { id: String(user._id), jti },
      JWT_SECRET,
      { expiresIn: '2h', issuer: 'BloodCare-CSE447', audience: 'BloodCare-Web', algorithm: 'HS256' }
    );
    res.cookie('bloodcare_session', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      maxAge: SESSION_TTL_MS,
      path: '/'
    });
    return res.json({ message: 'Login successful', tokenMarker: 'cookie-session', user: safeUser(user) });
  } catch (error) {
    if (error.name === 'VersionError') return res.status(409).json({ message: 'This verification code was used in another request. Log in again.' });
    console.error('[AUTH] OTP verification failed:', error.message);
    return res.status(500).json({ message: 'OTP verification failed' });
  }
});

router.get('/me', auth, (req, res) => res.json(safeUser(req.user)));

router.put('/me', auth, async (req, res) => {
  try {
    const allowed = ['name', 'email', 'phone', 'location', 'bloodGroup'];
    const body = req.body || {};
    if (body.email !== undefined) {
      const email = String(body.email).trim().toLowerCase();
      if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({ message: 'Enter a valid email address' });
      }
      if (!body.currentPassword || !(await req.user.matchPassword(body.currentPassword))) {
        return res.status(403).json({ message: 'Current password is required to change your email' });
      }
      const lookup = makeBlindIndex('email', email);
      const other = await User.findOne({ emailLookup: lookup });
      if (other && String(other._id) !== String(req.user._id)) return res.status(409).json({ message: 'Email already in use' });
      req.user.email = email;
    }

    if (body.bloodGroup !== undefined &&
        !['O+', 'O-', 'A+', 'A-', 'B+', 'B-', 'AB+', 'AB-'].includes(body.bloodGroup)) {
      return res.status(400).json({ message: 'Invalid blood group' });
    }
    for (const field of allowed) {
      if (field !== 'email' && body[field] !== undefined) {
        if (typeof body[field] !== 'string' || !body[field].trim()) {
          return res.status(400).json({ message: `Invalid ${field}` });
        }
        req.user[field] = body[field].trim();
      }
    }
    if (String(req.user.name || '').length > 100 ||
        String(req.user.phone || '').length > 30 ||
        String(req.user.location || '').length > 200) {
      return res.status(400).json({ message: 'Name, phone or location exceeds the allowed length' });
    }
    await req.user.save();

    // Keep the donor record synchronized with the encrypted user profile.
    const donor = await Donor.findOne({ userId: req.user._id });
    if (donor) {
      const locationChanged = String(donor.location || '') !== String(req.user.location || '');
      donor.name = req.user.name;
      donor.bloodGroup = req.user.bloodGroup;
      donor.phone = req.user.phone;
      donor.location = req.user.location;
      if (locationChanged) {
        const coordinates = getCoordinatesByRegion(req.user.location);
        donor.coordinates = coordinates
          ? { type: 'Point', coordinates: [coordinates.longitude, coordinates.latitude] }
          : null;
      }
      await donor.save();
    }

    return res.json({ message: 'Profile updated', user: safeUser(req.user) });
  } catch (error) {
    return res.status(400).json({ message: 'Profile update failed', details: error.message });
  }
});

router.post('/change-password', auth, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;
    if (!currentPassword || !newPassword) return res.status(400).json({ message: 'Current and new passwords are required' });
    if (String(newPassword).length < 8) return res.status(400).json({ message: 'New password must contain at least 8 characters' });
    if (!(await req.user.matchPassword(currentPassword))) return res.status(400).json({ message: 'Current password is incorrect' });

    req.user.password = newPassword;
    await req.user.save();
    await revokeUserSessions(req.user._id);
    await logEvent('PASSWORD_CHANGED', { userId: req.user._id, metadata: { sessionsRevoked: true } });
    clearSessionCookie(res);
    return res.json({ message: 'Password changed. Please log in again.' });
  } catch (error) {
    return res.status(500).json({ message: 'Unable to change password' });
  }
});

router.post('/logout', auth, async (req, res) => {
  try {
    req.session.revokedAt = new Date();
    await req.session.save();
    await logEvent('SESSION_REVOKED', { userId: req.user._id, metadata: { reason: 'logout' } });
    clearSessionCookie(res);
    return res.json({ message: 'Logged out successfully' });
  } catch {
    clearSessionCookie(res);
    return res.status(500).json({ message: 'Unable to revoke session' });
  }
});

router.patch('/:id/role', auth, requireRole('admin'), async (req, res) => {
  try {
    const { role, status } = req.body;
    if (role && !['admin', 'donor', 'recipient'].includes(role)) return res.status(400).json({ message: 'Invalid role' });
    if (status && !['Active', 'Inactive'].includes(status)) return res.status(400).json({ message: 'Invalid account status' });

    const user = await User.findById(req.params.id);
    if (!user) return res.status(404).json({ message: 'User not found' });
    if (role) user.role = role;
    if (status) user.status = status;
    await user.save();

    if (status === 'Inactive' || role) {
      await revokeUserSessions(user._id);
    }
    return res.json({ message: 'User updated; existing sessions revoked where permissions changed', user: safeUser(user) });
  } catch {
    return res.status(400).json({ message: 'User update failed' });
  }
});

router.get('/all-users', auth, requireRole('admin'), async (_req, res) => {
  try {
    const users = await User.find().sort({ createdAt: -1 });
    return res.json(users.map(safeUser));
  } catch {
    return res.status(500).json({ message: 'Unable to fetch users' });
  }
});

module.exports = router;
