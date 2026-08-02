const { Router } = require('express');
const { body, validationResult } = require('express-validator');
const { v4: uuidv4 } = require('uuid');
const crypto = require('node:crypto');
const { getDb } = require('../db/init');
const { hashPassword, verifyPassword, signAccess, signRefresh, verifyToken, hashToken } = require('../middleware/auth');

const router = Router();

function audit(db, userId, action, details, ip) {
  db.prepare('INSERT INTO audit_log (user_id, action, details, ip_address) VALUES (?, ?, ?, ?)').run(userId || null, action, details || null, ip || null);
}

router.post('/register', [
  body('username').trim().isLength({ min: 3, max: 30 }).matches(/^[a-zA-Z0-9._-]+$/),
  body('email').isEmail().normalizeEmail(),
  body('password').isLength({ min: 8 }).matches(/[A-Z]/).matches(/[0-9]/),
  body('full_name').trim().isLength({ min: 2, max: 100 }),
  body('nhs_number').optional({ nullable: true }).trim()
], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(422).json({ errors: errors.array() });

  const { username, email, password, full_name, nhs_number, date_of_birth, phone } = req.body;
  const db = getDb();

  const existing = db.prepare('SELECT id FROM users WHERE email = ? OR username = ?').get(email, username);
  if (existing) return res.status(409).json({ error: 'Username or email already taken' });

  hashPassword(password).then(hash => {
    const result = db.prepare(
      'INSERT INTO users (username, email, password_hash, role, full_name, nhs_number, date_of_birth, phone) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(username, email, hash, 'patient', full_name, nhs_number || null, date_of_birth || null, phone || null);

    audit(db, result.lastInsertRowid, 'register', `New patient: ${email}`, req.ip);
    res.status(201).json({ message: 'Account created', id: result.lastInsertRowid });
  }).catch(() => res.status(500).json({ error: 'Registration failed' }));
});

router.post('/login', [
  body('email').isEmail().normalizeEmail(),
  body('password').notEmpty()
], (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(422).json({ errors: errors.array() });

  const { email, password } = req.body;
  const db = getDb();

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  verifyPassword(password, user.password_hash).then(ok => {
    if (!ok) {
      audit(db, user.id, 'login_fail', null, req.ip);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const payload = { sub: user.id, role: user.role, email: user.email };
    const accessToken = signAccess(payload);
    const refreshToken = signRefresh(payload);
    const tokenHash = hashToken(refreshToken);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();

    db.prepare('INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)').run(user.id, tokenHash, expiresAt);

    const csrfToken = crypto.randomBytes(32).toString('hex');
    res.cookie('csrf_token', csrfToken, { httpOnly: false, sameSite: 'strict' });

    audit(db, user.id, 'login', null, req.ip);
    res.json({ access_token: accessToken, refresh_token: refreshToken, csrf_token: csrfToken, role: user.role });
  }).catch(() => res.status(500).json({ error: 'Login failed' }));
});

router.post('/refresh', (req, res) => {
  const { refresh_token } = req.body;
  if (!refresh_token) return res.status(400).json({ error: 'Refresh token required' });

  try {
    const payload = verifyToken(refresh_token);
    const db = getDb();
    const tokenHash = hashToken(refresh_token);
    const stored = db.prepare('SELECT * FROM refresh_tokens WHERE token_hash = ? AND revoked = 0').get(tokenHash);
    if (!stored) return res.status(401).json({ error: 'Invalid refresh token' });

    if (new Date(stored.expires_at) < new Date()) {
      db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE id = ?').run(stored.id);
      return res.status(401).json({ error: 'Refresh token expired' });
    }

    const newPayload = { sub: payload.sub, role: payload.role, email: payload.email };
    const accessToken = signAccess(newPayload);
    res.json({ access_token: accessToken });
  } catch {
    res.status(401).json({ error: 'Invalid refresh token' });
  }
});

router.post('/logout', (req, res) => {
  const { refresh_token } = req.body;
  if (refresh_token) {
    const db = getDb();
    const tokenHash = hashToken(refresh_token);
    db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?').run(tokenHash);
  }
  res.clearCookie('csrf_token');
  res.json({ message: 'Logged out' });
});

router.get('/me', require('../middleware/auth').requireAuth, (req, res) => {
  const db = getDb();
  const user = db.prepare('SELECT id, username, email, role, full_name, nhs_number, phone, registered_gp_id, created_at FROM users WHERE id = ?').get(req.user.sub);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json(user);
});

module.exports = router;
