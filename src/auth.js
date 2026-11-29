// auth.js — password hashing (bcrypt), JWT issuing/verification, RBAC middleware.
// Passwords are never stored in plaintext: bcryptjs with cost 10.
// Role is taken only from the verified JWT, never from the request body.
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');

function jwtSecret() {
  return process.env.JWT_SECRET || 'dev-secret-change-me';
}

async function hashPassword(password) {
  return bcrypt.hash(password, 10);
}

async function comparePassword(password, hash) {
  return bcrypt.compare(password, hash);
}

function signToken(user) {
  return jwt.sign(
    { sub: user.id, username: user.username, role: user.role },
    jwtSecret(),
    { expiresIn: '1h' },
  );
}

function authenticateToken(req, res, next) {
  const header = req.headers.authorization || '';
  const parts = header.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer' || !parts[1]) {
    return res.status(401).json({ error: 'unauthorized', message: 'Missing or malformed Authorization Bearer token' });
  }
  try {
    const payload = jwt.verify(parts[1], jwtSecret());
    req.user = { id: payload.sub, username: payload.username, role: payload.role };
    return next();
  } catch (_e) {
    return res.status(401).json({ error: 'unauthorized', message: 'Invalid or expired token' });
  }
}

function requireAdmin(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'unauthorized', message: 'Authentication required' });
  }
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'forbidden', message: 'Admin role required' });
  }
  return next();
}

// Seed a first admin only when no admin exists yet, from env vars.
// This is the only way an admin account appears without an existing admin;
// POST /auth/register always creates role=user.
async function ensureSeedAdmin() {
  const username = process.env.SEED_ADMIN_USERNAME;
  const password = process.env.SEED_ADMIN_PASSWORD;
  if (!username || !password) return null;
  if (await db.countAdmins() > 0) return null;
  if (await db.findUserByUsername(username)) return null;
  const password_hash = await hashPassword(password);
  return db.createUser({ username, email: `${username}@local`, password_hash, role: 'admin' });
}

module.exports = { hashPassword, comparePassword, signToken, authenticateToken, requireAdmin, ensureSeedAdmin };
