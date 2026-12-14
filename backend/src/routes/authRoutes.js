const express = require('express');
const router = express.Router();
const { register, verifyEmail, login, me } = require('../controllers/authController');
const authMiddleware = require('../Middleware/authMiddleware');
const { authLimiter } = require('../Middleware/rateLimit');

router.post('/register', authLimiter, register);
router.post('/verify-email', authLimiter, verifyEmail);
router.post('/login', authLimiter, login);
router.get('/me', authMiddleware, me);

module.exports = router;
