require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const path = require('path');
const keyManager = require('./security/keyManager');

const app = express();
const PORT = Number(process.env.PORT || 1320);

function validateSecurityEnvironment() {
  const required = ['JWT_SECRET', 'INTEGRITY_SECRET', 'INDEX_SECRET', 'OTP_SECRET'];
  for (const name of required) {
    if (!process.env[name] || process.env[name].length < 32) {
      throw new Error(`${name} must be configured with at least 32 characters. Run "npm run setup".`);
    }
  }
  if (new Set(required.map(name => process.env[name])).size !== required.length) {
    throw new Error('JWT_SECRET, INTEGRITY_SECRET, INDEX_SECRET and OTP_SECRET must all be different values.');
  }
  if (!process.env.KEY_VAULT_PASSPHRASE || process.env.KEY_VAULT_PASSPHRASE.length < 20) {
    throw new Error('KEY_VAULT_PASSPHRASE must contain at least 20 characters. Run "npm run setup".');
  }
  if (process.env.NODE_ENV === 'production') {
    if (!process.env.APP_ORIGIN || !process.env.APP_ORIGIN.startsWith('https://')) {
      throw new Error('Production requires APP_ORIGIN to be your HTTPS application origin.');
    }
    if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS) {
      throw new Error('Production requires SMTP_HOST, SMTP_USER and SMTP_PASS for email OTP delivery.');
    }
  }
}

validateSecurityEnvironment();
app.disable('x-powered-by');
app.set('trust proxy', process.env.TRUST_PROXY === 'true' ? 1 : false);

const allowedOrigins = new Set([process.env.APP_ORIGIN].filter(Boolean));
if (process.env.NODE_ENV !== 'production') {
  allowedOrigins.add(`http://localhost:${PORT}`);
  allowedOrigins.add(`http://127.0.0.1:${PORT}`);
}

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.has(origin)) return callback(null, true);
    return callback(new Error('Origin is not allowed by CORS'));
  },
  credentials: true
}));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'frontend')));
app.use('/frontend', express.static(path.join(__dirname, 'frontend')));

app.get('/api/health', (_req, res) => res.json({ status: 'ok', service: 'BloodCare CSE447' }));
app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'frontend', 'index.html')));

app.use('/api/auth', require('./routes/authRoutes'));
app.use('/api/donors', require('./routes/donorRoutes'));
app.use('/api/requests', require('./routes/requestRoutes'));
app.use('/api/dashboard', require('./routes/dashboardRoutes'));
app.use('/api/analytics', require('./routes/analyticsRoutes'));
app.use('/api/donations', require('./routes/donationRoutes'));
app.use('/api/security', require('./routes/securityRoutes'));

app.use((req, res) => res.status(404).json({ message: 'API endpoint not found' }));
app.use((error, _req, res, _next) => {
  console.error('[SERVER] Request error:', error.message);
  const status = error.status || 500;
  res.status(status).json({ message: status === 500 ? 'Internal server error' : error.message });
});

async function start() {
  try {
    keyManager.initialize();
    await mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/blood_donation_db');
    console.log('MongoDB connected. RSA/ECC encrypted key vault ready.');
    return app.listen(PORT, () => {
      console.log(`BloodCare running at http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error('[STARTUP] Startup failed:', error.message);
    process.exitCode = 1;
    throw error;
  }
}

if (require.main === module) {
  start().catch(() => process.exit(1));
}

module.exports = { app, start, validateSecurityEnvironment };
