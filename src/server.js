// server.js — safira-tasks API.
// Style note: the broken-app example in muse-bench-kit used Express with
// GET /health, POST /login and GET /admin/users. This app keeps that shape
// (Express + JSON, /health, /auth/*, /admin/*) but fixes the flaws in it:
// hashed passwords, signed JWTs, validation on every endpoint, RBAC and
// ownership checks in the service layer, and real SQLite/Postgres storage.
const express = require('express');
const db = require('./db');
const { hashPassword, comparePassword, signToken, authenticateToken, requireAdmin, ensureSeedAdmin } = require('./auth');
const {
  isValidId, validateRegister, validateLogin, validateAdminCreateUser,
  validateTaskCreate, validateTaskUpdate, validateTaskQuery, validationError,
} = require('./validation');
const taskService = require('./services/tasks');

function createApp() {
  const app = express();
  app.use(express.json({ limit: '100kb' }));

  // No request logging of bodies/headers (the broken-app logged everything).

  app.get('/health', (req, res) => {
    res.json({ ok: true, db: db.usePostgres ? 'postgres' : 'sqlite' });
  });

  // ---- Auth ----
  app.post('/auth/register', async (req, res, next) => {
    try {
      const errors = validateRegister(req.body);
      if (errors.length) return validationError(res, errors);
      const { username, email, password } = req.body;
      // Role from the body is ignored on purpose: registration always
      // creates a regular user, so nobody can self-promote to admin.
      if (await db.findUserByUsername(username.trim())) {
        return res.status(409).json({ error: 'conflict', message: 'Username already exists' });
      }
      if (await db.findUserByEmail(email.trim())) {
        return res.status(409).json({ error: 'conflict', message: 'Email already exists' });
      }
      const password_hash = await hashPassword(password);
      const user = await db.createUser({ username: username.trim(), email: email.trim(), password_hash, role: 'user' });
      return res.status(201).json({ user });
    } catch (e) { return next(e); }
  });

  app.post('/auth/login', async (req, res, next) => {
    try {
      const errors = validateLogin(req.body);
      if (errors.length) return validationError(res, errors);
      const user = await db.findUserByUsername(req.body.username.trim());
      if (!user) return res.status(401).json({ error: 'unauthorized', message: 'Invalid username or password' });
      if (!(await comparePassword(req.body.password, user.password_hash))) {
        return res.status(401).json({ error: 'unauthorized', message: 'Invalid username or password' });
      }
      const token = signToken(user);
      return res.json({ token, user: db.publicUser(user) });
    } catch (e) { return next(e); }
  });

  app.get('/auth/me', authenticateToken, async (req, res, next) => {
    try {
      const user = await db.findUserById(req.user.id);
      if (!user) return res.status(404).json({ error: 'not_found', message: 'User not found' });
      return res.json({ user: db.publicUser(user) });
    } catch (e) { return next(e); }
  });

  // ---- Admin ----
  app.get('/admin/users', authenticateToken, requireAdmin, async (req, res, next) => {
    try {
      return res.json({ users: await db.listUsers() });
    } catch (e) { return next(e); }
  });

  app.post('/admin/users', authenticateToken, requireAdmin, async (req, res, next) => {
    try {
      const errors = validateAdminCreateUser(req.body);
      if (errors.length) return validationError(res, errors);
      const { username, email, password, role } = req.body;
      if (await db.findUserByUsername(username.trim())) {
        return res.status(409).json({ error: 'conflict', message: 'Username already exists' });
      }
      if (await db.findUserByEmail(email.trim())) {
        return res.status(409).json({ error: 'conflict', message: 'Email already exists' });
      }
      const password_hash = await hashPassword(password);
      const user = await db.createUser({ username: username.trim(), email: email.trim(), password_hash, role: role || 'user' });
      return res.status(201).json({ user });
    } catch (e) { return next(e); }
  });

  // ---- Tasks (auth required, ownership enforced in the service layer) ----
  app.get('/tasks', authenticateToken, async (req, res, next) => {
    try {
      const errors = validateTaskQuery(req.query);
      if (errors.length) return validationError(res, errors);
      let userIdFilter;
      if (req.query.user_id !== undefined) {
        if (!isValidId(req.query.user_id)) {
          return validationError(res, ['user_id must be a positive integer']);
        }
        userIdFilter = Number(req.query.user_id);
      }
      const result = await taskService.listTasksForUser(req.user, {
        q: req.query.q, status: req.query.status, priority: req.query.priority,
        limit: req.query.limit, offset: req.query.offset, userId: userIdFilter,
      });
      return res.json({ tasks: result.tasks });
    } catch (e) { return next(e); }
  });

  app.post('/tasks', authenticateToken, async (req, res, next) => {
    try {
      const errors = validateTaskCreate(req.body);
      if (errors.length) return validationError(res, errors);
      const result = await taskService.createTaskForUser(req.user, req.body);
      return res.status(result.status).json({ task: result.task });
    } catch (e) { return next(e); }
  });

  app.get('/tasks/:id', authenticateToken, async (req, res, next) => {
    try {
      if (!isValidId(req.params.id)) return validationError(res, ['id must be a positive integer']);
      const result = await taskService.getTaskForUser(req.user, req.params.id);
      if (!result.ok) return res.status(result.status).json({ error: result.error, message: result.message });
      return res.json({ task: result.task });
    } catch (e) { return next(e); }
  });

  async function handleUpdate(req, res, next) {
    try {
      if (!isValidId(req.params.id)) return validationError(res, ['id must be a positive integer']);
      const errors = validateTaskUpdate(req.body);
      if (errors.length) return validationError(res, errors);
      const result = await taskService.updateTaskForUser(req.user, req.params.id, req.body);
      if (!result.ok) return res.status(result.status).json({ error: result.error, message: result.message });
      return res.json({ task: result.task });
    } catch (e) { return next(e); }
  }
  app.put('/tasks/:id', authenticateToken, handleUpdate);
  app.patch('/tasks/:id', authenticateToken, handleUpdate);

  app.delete('/tasks/:id', authenticateToken, async (req, res, next) => {
    try {
      if (!isValidId(req.params.id)) return validationError(res, ['id must be a positive integer']);
      const result = await taskService.deleteTaskForUser(req.user, req.params.id);
      if (!result.ok) return res.status(result.status).json({ error: result.error, message: result.message });
      return res.json({ deleted: true, task: result.task });
    } catch (e) { return next(e); }
  });

  // 404 for unknown routes, in the same JSON shape as the rest of the API.
  app.use((req, res) => res.status(404).json({ error: 'not_found', message: 'Route not found' }));

  // Central error handler: never leak stack traces or internals to clients.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err && err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'validation_error', message: 'Invalid JSON body', details: ['body must be valid JSON'] });
    }
    console.error(err);
    return res.status(500).json({ error: 'internal_error', message: 'Internal server error' });
  });

  return app;
}

async function start() {
  await db.initDb();
  await ensureSeedAdmin();
  const app = createApp();
  const port = Number(process.env.PORT) || 3000;
  const server = app.listen(port, () => {
    console.log(`safira-tasks listening on port ${port} (db=${db.usePostgres ? 'postgres' : 'sqlite'})`);
  });
  return { app, server };
}

if (require.main === module) {
  start().catch((e) => { console.error(e); process.exit(1); });
}

module.exports = { createApp, start };
