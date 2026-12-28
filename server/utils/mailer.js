// Sends the verification and password-reset emails.
//  - SMTP_URL set      -> real email through nodemailer (for example smtps://user:pass@smtp.example.com)
//  - SMTP_URL not set  -> development mode: the message is printed in the server terminal and kept in
//                         `outbox` (production without SMTP sends nothing and never prints links)
const nodemailer = require("nodemailer");

const outbox = [];
let transport;

const appUrl = () => String(process.env.APP_URL || String(process.env.CORS_ORIGIN || "http://localhost:5173").split(",")[0]).replace(/\/$/, "");

async function sendMail({ to, subject, text }) {
  const from = process.env.MAIL_FROM || "SBOMShield <no-reply@sbomshield.local>";
  if (process.env.SMTP_URL) {
    transport ||= nodemailer.createTransport(process.env.SMTP_URL);
    await transport.sendMail({ from, to, subject, text });
    return { delivered: true };
  }
  if (process.env.NODE_ENV === "production") {
    console.warn(`[mail] SMTP_URL is not set, so the email "${subject}" was NOT sent.`);
    return { delivered: false };
  }
  outbox.push({ to, subject, text, at: new Date() });
  if (outbox.length > 25) outbox.shift();
  console.log(`\n[dev mail] To: ${to}\n[dev mail] Subject: ${subject}\n${text}\n`);
  return { delivered: false, dev: true };
}

const verifyEmailMessage = (name, token) => ({
  subject: "Confirm your SBOMShield email address",
  text: `Hi ${name},\n\nConfirm your email address by opening this link (valid for 24 hours):\n${appUrl()}/verify-email?token=${token}\n\nIf you did not create an account, you can ignore this message.`,
});

const resetPasswordMessage = (name, token) => ({
  subject: "Reset your SBOMShield password",
  text: `Hi ${name},\n\nSomeone asked to reset the password for this account. Open this link within 30 minutes to choose a new one:\n${appUrl()}/reset-password?token=${token}\n\nIf this was not you, ignore this message: your password stays the same.`,
});

module.exports = { sendMail, outbox, verifyEmailMessage, resetPasswordMessage, appUrl };
