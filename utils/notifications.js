const nodemailerAvailable = (() => {
  try { require.resolve('nodemailer'); return true; } catch { return false; }
})();
const twilioAvailable = (() => {
  try { require.resolve('twilio'); return true; } catch { return false; }
})();
const { logEvent } = require('./analyticsService');

async function sendEmailNotification(recipientEmail, subject, body) {
  const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, EMAIL_FROM } = process.env;
  if (!nodemailerAvailable || !SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
    // Never write OTPs, message bodies, recipient addresses or phone numbers to logs.
    console.warn('[NOTIFICATION] SMTP is not configured; email was not delivered.');
    return false;
  }

  try {
    const nodemailer = require('nodemailer');
    const port = Number(SMTP_PORT || 587);
    const transporter = nodemailer.createTransport({
      host: SMTP_HOST,
      port,
      secure: port === 465,
      auth: { user: SMTP_USER, pass: SMTP_PASS }
    });
    await transporter.sendMail({
      from: EMAIL_FROM || SMTP_USER,
      to: recipientEmail,
      subject,
      text: body
    });
    await logEvent('NOTIFICATION_SENT', {
      metadata: { notificationType: 'EMAIL', recipientEmail, subject }
    });
    return true;
  } catch (error) {
    console.error('[NOTIFICATION] Email delivery failed:', error.message);
    return false;
  }
}

async function sendSmsNotification(recipientPhone, message) {
  const { TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM } = process.env;
  if (!twilioAvailable || !TWILIO_ACCOUNT_SID || !TWILIO_AUTH_TOKEN || !TWILIO_FROM) {
    console.warn('[NOTIFICATION] SMS provider is not configured; SMS was not delivered.');
    return false;
  }
  try {
    const twilio = require('twilio');
    const client = twilio(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN);
    await client.messages.create({ from: TWILIO_FROM, to: recipientPhone, body: message });
    return true;
  } catch (error) {
    console.error('[NOTIFICATION] SMS delivery failed:', error.message);
    return false;
  }
}

async function sendNotificationsNearby(donors, request) {
  const message = `New blood request: ${request.bloodGroup} needed at ${request.location} (urgency: ${request.urgencyLevel})`;
  console.log(`[NOTIFICATION] Attempting delivery to ${donors.length} eligible donor(s).`);
  for (const donor of donors) {
    const donorEmail = donor.email || donor.userId?.email;
    if (donorEmail) {
      await sendEmailNotification(donorEmail, 'New Blood Request Nearby', message);
    }
  }
}

module.exports = { sendEmailNotification, sendSmsNotification, sendNotificationsNearby };
