const rateLimit = require('express-rate-limit');

// login/register: stops password guessing and signup spam
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Too many requests. Please try again in a few minutes.' },
});

// scans call Gemini, so keep them tight to protect the API quota
const scanLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Too many scans. Please wait a minute and try again.' },
});

module.exports = { authLimiter, scanLimiter };
