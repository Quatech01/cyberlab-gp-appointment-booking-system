const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { body } = require('express-validator');
const path = require('node:path');
const crypto = require('node:crypto');

const { getDb } = require('./db/init');
const { seed } = require('./db/seed');
const authRoutes = require('./routes/authRoutes');
const gpRoutes = require('./routes/gpRoutes');
const appointmentRoutes = require('./routes/appointmentRoutes');
const { requireAuth, requireRole } = require('./middleware/auth');

const app = express();

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:"],
    }
  },
  hsts: { maxAge: 31536000, includeSubDomains: true }
}));

app.use(express.json());

const cookieParser = require('express').Router();
app.use((req, _res, next) => {
  req.cookies = {};
  const cookieHeader = req.headers['cookie'];
  if (cookieHeader) {
    cookieHeader.split(';').forEach(pair => {
      const [k, ...v] = pair.trim().split('=');
      req.cookies[k.trim()] = v.join('=');
    });
  }
  next();
});

app.use((req, res, next) => {
  res.cookie = res.cookie || function(name, val, opts = {}) {
    let str = `${name}=${val}`;
    if (opts.httpOnly) str += '; HttpOnly';
    if (opts.sameSite) str += `; SameSite=${opts.sameSite}`;
    if (opts.secure) str += '; Secure';
    const existing = res.getHeader('Set-Cookie') || [];
    const arr = Array.isArray(existing) ? existing : [existing];
    res.setHeader('Set-Cookie', [...arr, str]);
    return res;
  };
  res.clearCookie = res.clearCookie || function(name) {
    const existing = res.getHeader('Set-Cookie') || [];
    const arr = Array.isArray(existing) ? existing : [existing];
    res.setHeader('Set-Cookie', [...arr, `${name}=; Max-Age=0`]);
    return res;
  };
  next();
});

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20, message: { error: 'Too many requests' } });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, max: 100, message: { error: 'Too many requests' } });

app.use('/api/auth', authLimiter);
app.use('/api/', apiLimiter);

function csrfGuard(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  if (req.path.startsWith('/api/auth/login') || req.path.startsWith('/api/auth/register') || req.path.startsWith('/api/auth/refresh') || req.path.startsWith('/api/auth/logout')) return next();
  const csrfHeader = req.headers['x-csrf-token'];
  const csrfCookie = req.cookies['csrf_token'];
  if (!csrfHeader || !csrfCookie || csrfHeader !== csrfCookie) {
    return res.status(403).json({ error: 'CSRF token mismatch' });
  }
  next();
}

app.use(csrfGuard);

app.get('/health', (_req, res) => res.json({ status: 'ok' }));

app.use('/api/auth', authRoutes);
app.use('/api/gps', gpRoutes);
app.use('/api/appointments', appointmentRoutes);

app.get('/api/admin/users', requireAuth, requireRole('admin'), (_req, res) => {
  const db = getDb();
  const users = db.prepare('SELECT id, username, email, role, full_name, nhs_number, created_at FROM users').all();
  res.json(users);
});

app.get('/api/admin/audit-log', requireAuth, requireRole('admin'), (_req, res) => {
  const db = getDb();
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT 100').all();
  res.json(rows);
});

app.use('/api/*', (_req, res) => res.status(404).json({ error: 'Not found' }));

app.use(express.static(path.join(__dirname, '..', 'frontend')));
app.get('*', (_req, res) => {
  res.sendFile(path.join(__dirname, '..', 'frontend', 'index.html'));
});

function start(port = 3000) {
  getDb();
  seed();
  return new Promise((resolve) => {
    const server = app.listen(port, '127.0.0.1', () => resolve(server));
  });
}

module.exports = { app, start };

if (require.main === module) {
  start(3000).then(() => console.log('GP Appointment Booking System running on http://127.0.0.1:3000'));
}
