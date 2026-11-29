// tests/app.test.js — integration tests for safira-tasks.
// Run with: npm test   (node --test tests/)
// The app runs against an in-memory SQLite database for the whole file,
// so no test touches the real data/safira-tasks.db file.
// 10 tests: health, register+hash, register validation 400, login ok,
// login wrong password 401, RBAC user denied on admin, admin allowed,
// task CRUD + ownership 403, search & filter, task validation 400.
const { describe, test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const bcrypt = require('bcryptjs');

process.env.SQLITE_PATH = ':memory:';
process.env.JWT_SECRET = 'test-secret-for-safira-tasks';

const db = require('../src/db');
const { createApp } = require('../src/server');

let server;
let base;

async function req(path, { method = 'GET', token, body } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${base}${path}`, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
  let json = null;
  try { json = await res.json(); } catch { /* empty body */ }
  return { status: res.status, json };
}

async function register(username, email = `${username}@example.test`, password = 'Password123') {
  return req('/auth/register', { method: 'POST', body: { username, email, password } });
}

async function login(username, password = 'Password123') {
  const r = await req('/auth/login', { method: 'POST', body: { username, password } });
  return r;
}

before(async () => {
  await db.initDb();
  const app = createApp();
  server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  await db.closeDb();
});

describe('safira-tasks', () => {
  test('1. health returns ok', async () => {
    const r = await req('/health');
    assert.equal(r.status, 200);
    assert.equal(r.json.ok, true);
  });

  test('2. register creates a user and stores a bcrypt hash, not plaintext', async () => {
    const r = await register('alice');
    assert.equal(r.status, 201);
    assert.equal(r.json.user.username, 'alice');
    assert.equal(r.json.user.role, 'user');
    assert.equal(r.json.user.password_hash, undefined);
    const row = await db.findUserByUsername('alice');
    assert.ok(row.password_hash);
    assert.notEqual(row.password_hash, 'Password123');
    assert.equal(await bcrypt.compare('Password123', row.password_hash), true);
  });

  test('3. register with invalid input is rejected with 400 (validation test)', async () => {
    const r = await req('/auth/register', { method: 'POST', body: { username: 'ab', email: 'not-an-email', password: 'short' } });
    assert.equal(r.status, 400);
    assert.equal(r.json.error, 'validation_error');
    assert.ok(Array.isArray(r.json.details) && r.json.details.length >= 2);
  });

  test('4. login succeeds with the correct password and returns a token', async () => {
    const r = await login('alice');
    assert.equal(r.status, 200);
    assert.ok(typeof r.json.token === 'string' && r.json.token.length > 10);
    assert.equal(r.json.user.username, 'alice');
  });

  test('5. login fails with the wrong password (401)', async () => {
    const r = await login('alice', 'WrongPassword123');
    assert.equal(r.status, 401);
    assert.equal(r.json.error, 'unauthorized');
  });

  test('6. RBAC: a regular user is denied on the admin endpoint (403)', async () => {
    const { json } = await login('alice');
    const r = await req('/admin/users', { token: json.token });
    assert.equal(r.status, 403);
    assert.equal(r.json.error, 'forbidden');
  });

  test('7. admin can list users on the admin endpoint', async () => {
    // Create an admin directly in the DB (register never grants admin).
    const { hashPassword } = require('../src/auth');
    const hash = await hashPassword('AdminPass123');
    await db.createUser({ username: 'admin1', email: 'admin1@example.test', password_hash: hash, role: 'admin' });
    const { json } = await login('admin1', 'AdminPass123');
    const r = await req('/admin/users', { token: json.token });
    assert.equal(r.status, 200);
    assert.ok(r.json.users.some((u) => u.username === 'alice'));
    assert.ok(r.json.users.every((u) => u.password_hash === undefined));
  });

  test('8. task CRUD works and ownership is enforced (other user gets 403)', async () => {
    const alice = (await login('alice')).json;
    const created = await req('/tasks', { method: 'POST', token: alice.token, body: { title: 'Belajar API', description: 'baca docs', priority: 'high' } });
    assert.equal(created.status, 201);
    const id = created.json.task.id;
    const got = await req(`/tasks/${id}`, { token: alice.token });
    assert.equal(got.status, 200);
    assert.equal(got.json.task.title, 'Belajar API');

    await register('bob');
    const bob = (await login('bob')).json;
    const forbidden = await req(`/tasks/${id}`, { token: bob.token });
    assert.equal(forbidden.status, 403);

    const updated = await req(`/tasks/${id}`, { method: 'PUT', token: alice.token, body: { status: 'done' } });
    assert.equal(updated.status, 200);
    assert.equal(updated.json.task.status, 'done');

    const deleted = await req(`/tasks/${id}`, { method: 'DELETE', token: alice.token });
    assert.equal(deleted.status, 200);
    assert.equal(deleted.json.deleted, true);
    const afterDelete = await req(`/tasks/${id}`, { token: alice.token });
    assert.equal(afterDelete.status, 404);
  });

  test('9. search and filter return only matching tasks', async () => {
    const alice = (await login('alice')).json;
    await req('/tasks', { method: 'POST', token: alice.token, body: { title: 'Beli susu', status: 'todo', priority: 'low' } });
    await req('/tasks', { method: 'POST', token: alice.token, body: { title: 'Deploy API', status: 'in_progress', priority: 'high' } });
    await req('/tasks', { method: 'POST', token: alice.token, body: { title: 'Deploy frontend', status: 'todo', priority: 'high' } });

    const byStatus = await req('/tasks?status=todo', { token: alice.token });
    assert.ok(byStatus.json.tasks.length >= 2);
    assert.ok(byStatus.json.tasks.every((t) => t.status === 'todo'));

    const byQuery = await req('/tasks?q=Deploy', { token: alice.token });
    assert.equal(byQuery.json.tasks.length, 2);
    assert.ok(byQuery.json.tasks.every((t) => t.title.includes('Deploy')));

    const combined = await req('/tasks?q=Deploy&status=todo', { token: alice.token });
    assert.equal(combined.json.tasks.length, 1);
    assert.equal(combined.json.tasks[0].title, 'Deploy frontend');
  });

  test('10. creating a task with invalid input is rejected with 400', async () => {
    const alice = (await login('alice')).json;
    const r = await req('/tasks', { method: 'POST', token: alice.token, body: { title: '', status: 'bogus', priority: 'urgent', due_date: '2026-13-40' } });
    assert.equal(r.status, 400);
    assert.equal(r.json.error, 'validation_error');
    assert.ok(r.json.details.length >= 3);
    const unauth = await req('/tasks', { method: 'POST', body: { title: 'x' } });
    assert.equal(unauth.status, 401);
  });
});
