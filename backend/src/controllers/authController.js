const { supabase } = require('../config/supabase');
const { hashPassword, comparePassword } = require('../utils/password');
const { isValidEmail, isValidPassword, sanitizeEmail } = require('../utils/validation');
const { generateToken, generateVerificationToken } = require('../utils/jwt');
const { sendVerificationEmail } = require('../services/emailService');

const SIGNUP_CREDITS = 10;


async function register(req, res) {
  try {
    const { email, password } = req.body || {};

    if (typeof email !== 'string' || typeof password !== 'string' || !email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const cleanEmail = sanitizeEmail(email);

    if (!isValidEmail(cleanEmail)) {
      return res.status(400).json({ error: 'Invalid email format' });
    }

    const passwordCheck = isValidPassword(password);
    if (!passwordCheck.valid) {
      return res.status(400).json({ error: passwordCheck.message });
    }

    const { data: existingUser } = await supabase
      .from('users')
      .select('id')
      .eq('email', cleanEmail)
      .single();

    if (existingUser) {
      return res.status(409).json({ error: 'Email already registered' });
    }

    const passwordHash = await hashPassword(password);
    const verificationToken = generateVerificationToken();

    const { data: newUser, error: insertError } = await supabase
      .from('users')
      .insert({
        email: cleanEmail,
        password_hash: passwordHash,
        verification_token: verificationToken,
        is_verified: false,
        credits: SIGNUP_CREDITS
      })
      .select('id, email, credits, created_at')
      .single();

    if (insertError) {
      if (insertError.code === '23505') {
        return res.status(409).json({ error: 'Email already registered' });
      }
      console.error('Database error during registration:', insertError.message);
      return res.status(500).json({ error: 'Failed to create account' });
    }

    await sendVerificationEmail(cleanEmail, verificationToken);

    res.status(201).json({
      message: 'Registration successful! Please check your email to verify your account.',
      user: {
        id: newUser.id,
        email: newUser.email,
        credits: newUser.credits,
        isVerified: false
      }
    });

  } catch (error) {
    console.error('Registration error:', error.message);
    res.status(500).json({ error: 'An error occurred during registration' });
  }
}


async function verifyEmail(req, res) {
  try {
    const { token } = req.body || {};

    if (typeof token !== 'string' || !token) {
      return res.status(400).json({ error: 'Verification token is required' });
    }

    const { data: user, error: findError } = await supabase
      .from('users')
      .select('id, email, is_verified')
      .eq('verification_token', token)
      .single();

    if (findError || !user) {
      return res.status(400).json({ error: 'Invalid or expired verification token' });
    }

    if (user.is_verified) {
      return res.status(400).json({ error: 'Email already verified. You can login now.' });
    }

    const { error: updateError } = await supabase
      .from('users')
      .update({ is_verified: true, verification_token: null })
      .eq('id', user.id);

    if (updateError) {
      console.error('Failed to verify email:', updateError.message);
      return res.status(500).json({ error: 'Failed to verify email. Please try again.' });
    }

    res.status(200).json({
      message: 'Email verified successfully! You can now login.',
      email: user.email
    });

  } catch (error) {
    console.error('Email verification error:', error.message);
    res.status(500).json({ error: 'An error occurred during verification' });
  }
}


async function login(req, res) {
  try {
    const { email, password } = req.body || {};

    if (typeof email !== 'string' || typeof password !== 'string' || !email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const cleanEmail = sanitizeEmail(email);

    const { data: user, error: findError } = await supabase
      .from('users')
      .select('id, email, password_hash, is_verified, credits')
      .eq('email', cleanEmail)
      .single();

    // same message for unknown email and wrong password so attackers can't probe for accounts
    // PGRST116 = no rows; anything else is a real database problem
    if (findError && findError.code !== 'PGRST116') {
      console.error('Database error during login:', findError.message);
      return res.status(500).json({ error: 'An error occurred during login' });
    }

    if (findError || !user) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const isPasswordValid = await comparePassword(password, user.password_hash);
    if (!isPasswordValid) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    if (!user.is_verified) {
      return res.status(403).json({
        error: 'Please verify your email before logging in. Check your inbox.'
      });
    }

    const token = generateToken({ userId: user.id, email: user.email });

    res.status(200).json({
      message: 'Login successful!',
      token,
      user: {
        id: user.id,
        email: user.email,
        credits: user.credits,
        isVerified: user.is_verified
      }
    });

  } catch (error) {
    console.error('Login error:', error.message);
    res.status(500).json({ error: 'An error occurred during login' });
  }
}


async function me(req, res) {
  try {
    const { data: user, error } = await supabase
      .from('users')
      .select('id, email, credits, is_verified')
      .eq('id', req.user.userId)
      .single();

    if (error || !user) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.status(200).json({
      id: user.id,
      email: user.email,
      credits: user.credits,
      isVerified: user.is_verified
    });

  } catch (error) {
    console.error('Fetch user error:', error.message);
    res.status(500).json({ error: 'Failed to fetch user' });
  }
}


module.exports = { register, verifyEmail, login, me };
