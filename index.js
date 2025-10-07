require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { betterAuth } = require('better-auth');
const { Resend } = require('resend');

const RESEND_API_KEY = process.env.EMAIL_PROVIDER_API_KEY;
const MAIL_FROM = process.env.MAIL_FROM || 'CerebraUI <onboarding@resend.dev>';
const SERVICE_PUBLIC_URL = process.env.SERVICE_PUBLIC_URL || 'http://localhost:4000';

if (!RESEND_API_KEY) {
  console.warn('[BetterAuth] EMAIL_PROVIDER_API_KEY is not set. Test email route will fail until you set it.');
}

const resend = new Resend(RESEND_API_KEY);

const app = express();
app.use(cors());
app.use(express.json());

(async () => {
  const { Pool } = await import('pg');
  const { bearer } = await import('better-auth/plugins');
  const crypto = await import('node:crypto');

  // ---- DB Pool ----
  const pool = new Pool({ connectionString: process.env.DATABASE_URL });

  // tiny query helper
  async function q(text, params) {
    const { rows } = await pool.query(text, params);
    return rows;
  }

  // token helpers
  function randomToken(bytes = 32) {
    return crypto.randomBytes(bytes).toString('hex');
  }
  function hashToken(raw) {
    return crypto.createHash('sha256').update(raw).digest('hex');
  }

  // ---- BetterAuth ----
  const auth = betterAuth({
    database: pool,
    emailAndPassword: {
      enabled: true,
      requireEmailVerification: true, 
    },
    tokens: {
      emailVerificationTokenExpiresIn: '24h',
      passwordResetTokenExpiresIn: '1h',
    },
    plugins: [bearer()],
  });

  // ---- Auth Routes ----
  app.post('/api/auth/signup', async (req, res) => {
    try {
      const result = await auth.api.signUpEmail({ body: req.body });
      res.json(result);
    } catch (err) {
      console.error('signup error:', err);
      res.status(400).json({ error: err.message });
    }
  });

  app.post('/api/auth/login', async (req, res) => {
    try {
      const result = await auth.api.signInEmail({ body: req.body });
      res.json(result);
    } catch (err) {
      console.error('login error:', err);
      res.status(400).json({ error: err.message });
    }
  });

  // Kept as you had it (separate from the custom verification flow)
  app.post('/api/auth/reset-password', async (req, res) => {
    try {
      const result = await auth.api.resetPassword({ body: req.body });
      res.json(result);
    } catch (err) {
      console.error('reset error:', err);
      res.status(400).json({ error: err.message });
    }
  });

  // ---- Test Email (Resend) ----
  app.post('/api/auth/test-email', async (req, res) => {
    try {
      const { to } = req.body || {};
      if (!to) return res.status(400).json({ error: '`to` is required' });
      if (!RESEND_API_KEY) return res.status(500).json({ error: 'EMAIL_PROVIDER_API_KEY is not configured' });

      const response = await resend.emails.send({
        from: MAIL_FROM,
        to: Array.isArray(to) ? to : [to],
        subject: 'Resend test (dev)',
        html: '<p>Hello from <b>BetterAuth + Resend (dev)</b></p>',
        text: 'Hello from BetterAuth + Resend (dev)',
      });

      res.json({ ok: true, id: response?.data?.id || response?.id || null });
    } catch (e) {
      console.error('test-email error:', e);
      res.status(500).json({ error: e.message });
    }
  });

  // === EMAIL VERIFICATION (custom) ===

  // 1) Request a verification email
  app.post('/api/auth/request-verification', async (req, res) => {
    try {
      const { email } = req.body || {};
      if (!email) return res.status(400).json({ error: '`email` is required' });

      // Make sure user exists and not already verified
      const u = await q('SELECT id, "emailVerified" FROM "user" WHERE email = $1 LIMIT 1', [email]);
      const user = u[0];
      if (!user) return res.status(404).json({ error: 'User not found' });
      if (user.emailVerified) return res.json({ ok: true, message: 'Already verified' });

      // Invalidate previous tokens for this email
      await q('DELETE FROM verification WHERE identifier = $1', [email]);

      // Create and store a hashed token
      const raw = randomToken(32);
      const hashed = hashToken(raw);
      const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000); // 24h

      await q(
        `INSERT INTO verification (identifier, value, "expiresAt", "createdAt", "updatedAt")
         VALUES ($1, $2, $3, NOW(), NOW())`,
        [email, hashed, expiresAt]
      );

      const verifyLink =
        `${SERVICE_PUBLIC_URL}/api/auth/verify?token=${encodeURIComponent(raw)}&email=${encodeURIComponent(email)}`;

      // Send email
      await resend.emails.send({
        from: MAIL_FROM,
        to: [email],
        subject: 'Verify your email',
        html: `<p>Thanks for joining CerebraUI.</p>
               <p><a href="${verifyLink}">Click here to verify your email</a></p>
               <p>This link expires in 24 hours.</p>`,
        text: `Verify your email: ${verifyLink}`,
      });

      res.json({ ok: true });
    } catch (e) {
      console.error('request-verification error:', e);
      res.status(400).json({ error: e.message });
    }
  });

  // 2) Confirm verification
  app.get('/api/auth/verify', async (req, res) => {
    try {
      const { token, email } = req.query || {};
      if (!token || !email) return res.status(400).send('Missing token or email');

      const hashed = hashToken(String(token));
      const rows = await q(
        `SELECT 1 FROM verification
         WHERE identifier = $1 AND value = $2 AND "expiresAt" > NOW()
         LIMIT 1`,
        [email, hashed]
      );

      if (!rows[0]) return res.status(400).send('Invalid or expired token');

      // Mark user as verified
      await q(`UPDATE "user" SET "emailVerified" = true, "updatedAt" = NOW() WHERE email = $1`, [email]);

      // Remove the token so it can’t be reused
      await q(`DELETE FROM verification WHERE identifier = $1 AND value = $2`, [email, hashed]);

      // You can redirect to a UI page instead:
      // return res.redirect('http://localhost:3000/login?verified=1');
      res.send('✅ Email verified. You can close this tab and return to the app.');
    } catch (e) {
      console.error('verify error:', e);
      res.status(400).send('Verification failed');
    }
  });

  // ---- Session Introspection ----
  app.get('/api/auth/me', async (req, res) => {
    try {
      const authHeader = req.headers.authorization || '';
      if (!authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Missing or invalid Authorization header' });
      }
      const session = await auth.api.getSession({ headers: req.headers });
      if (!session?.user) return res.status(401).json({ error: 'Invalid session' });
      res.json({ user: session.user });
    } catch (e) {
      console.error('me error:', e);
      res.status(400).json({ error: e.message });
    }
  });

  app.listen(4000, () => console.log('✅ BetterAuth service running on port 4000'));
})();
