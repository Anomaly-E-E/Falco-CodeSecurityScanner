const isDevelopment = process.env.NODE_ENV === 'development';
const FRONTEND_URL = process.env.FRONTEND_URL || 'http://localhost:5173';

async function sendVerificationEmail(email, verificationToken) {
  const verificationLink = `${FRONTEND_URL}/verify-email?token=${verificationToken}`;

  // in development the email is printed to the terminal so you can click the link
  if (isDevelopment) {
    console.log('\n===== EMAIL SIMULATION =====');
    console.log('To:', email);
    console.log('Subject: Verify Your Falco AI Account');
    console.log(`
      Welcome to Falco AI!

      Please verify your email by clicking this link:
      ${verificationLink}

      If you didn't create an account, ignore this email.
    `);
    console.log('============================\n');
    return { success: true, mode: 'development' };
  }

  // TODO: real sending (e.g. nodemailer + the EMAIL_* env vars)
  console.warn('Email sending not configured, verification email was not sent');
  return { success: false, mode: 'production' };
}

module.exports = { sendVerificationEmail };
