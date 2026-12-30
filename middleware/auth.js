const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const User = require('../models/User');
const Session = require('../models/Session');
const { hmacSha256, verifyHmac } = require('../security/integrity');

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET must be configured with at least 32 characters. Run "npm run setup".');
}

function readCookie(req, name) {
  const raw = req.headers.cookie || '';
  const entry = raw.split(';').map(x => x.trim()).find(x => x.startsWith(`${name}=`));
  if (!entry) return null;
  try { return decodeURIComponent(entry.slice(name.length + 1)); }
  catch { return null; }
}

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function enforceSameOrigin(req, res) {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return true;
  const fetchSite = req.get('sec-fetch-site');
  if (fetchSite === 'cross-site') {
    res.status(403).json({ message: 'Cross-site request rejected' });
    return false;
  }
  const requestOrigin = req.headers.origin;
  if (!requestOrigin) return true;
  try {
    const origin = new URL(requestOrigin);
    if (origin.host !== req.get('host')) {
      res.status(403).json({ message: 'Cross-origin request rejected' });
      return false;
    }
    return true;
  } catch {
    res.status(403).json({ message: 'Invalid request origin' });
    return false;
  }
}

async function auth(req, res, next) {
  try {
    if (!enforceSameOrigin(req, res)) return;
    // Authentication is cookie-only. Authorization headers and localStorage tokens are never accepted.
    const token = readCookie(req, 'bloodcare_session');
    if (!token) return res.status(401).json({ message: 'Authentication required' });

    const decoded = jwt.verify(token, JWT_SECRET, {
      issuer: 'BloodCare-CSE447',
      audience: 'BloodCare-Web',
      algorithms: ['HS256']
    });
    if (!decoded.jti || !decoded.id) return res.status(401).json({ message: 'Invalid session token' });

    const session = await Session.findOne({
      jtiHash: sha256(decoded.jti),
      userId: decoded.id,
      revokedAt: null,
      expiresAt: { $gt: new Date() }
    });
    if (!session) return res.status(401).json({ message: 'Session expired or revoked' });
    const sessionFields = {
      userId: String(session.userId),
      jtiHash: session.jtiHash,
      expiresAt: session.expiresAt.toISOString(),
      userAgentHash: session.userAgentHash || null,
      revokedAt: session.revokedAt ? session.revokedAt.toISOString() : null
    };
    if (!verifyHmac(process.env.INTEGRITY_SECRET, sessionFields, session.sessionMac)) {
      return res.status(401).json({ message: 'Session integrity check failed' });
    }

    if (session.userAgentHash && session.userAgentHash !== sha256(req.get('user-agent') || '')) {
      session.revokedAt = new Date();
      await session.save();
      return res.status(401).json({ message: 'Session device fingerprint changed; please authenticate again' });
    }

    const user = await User.findById(decoded.id);
    if (!user || user.status !== 'Active') return res.status(401).json({ message: 'Account is inactive' });
    req.user = user;
    req.session = session;
    req.sessionJti = decoded.jti;
    return next();
  } catch {
    return res.status(401).json({ message: 'Authentication required' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    const allowed = !!req.user && (
      roles.includes(req.user.role) ||
      (roles.includes('donor') && req.user.isDonor) ||
      (roles.includes('recipient') && req.user.isRecipient)
    );
    if (!allowed) return res.status(403).json({ message: 'Forbidden: insufficient role' });
    return next();
  };
}

module.exports = { auth, requireRole, JWT_SECRET, sha256, readCookie };
