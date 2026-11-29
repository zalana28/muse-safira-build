// db.js — persistence layer for safira-tasks.
// SQLite by default (node:sqlite, no native build), Postgres when DATABASE_URL is set.
// Both backends expose the same async functions so the service layer never
// branches on the database type. Password hashes are never returned here.
const fs = require('fs');
const path = require('path');

const usePostgres = Boolean(process.env.DATABASE_URL);

let sqliteDb = null;
let pgPool = null;

function sqlitePath() {
  if (process.env.SQLITE_PATH) return process.env.SQLITE_PATH;
  return path.join(__dirname, '..', 'data', 'safira-tasks.db');
}

function initDb() {
  if (usePostgres) {
    // Lazy-require pg only on the Postgres path so SQLite installs stay light.
    const { Pool } = require('pg');
    pgPool = new Pool({ connectionString: process.env.DATABASE_URL });
    return pgPool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS tasks (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'todo' CHECK (status IN ('todo', 'in_progress', 'done')),
        priority TEXT NOT NULL DEFAULT 'medium' CHECK (priority IN ('low', 'medium', 'high')),
        due_date TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_tasks_user_id ON tasks(user_id);
      CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
    `).then(() => undefined);
  }

  const { DatabaseSync } = require('node:sqlite');
  const file = sqlitePath();
  if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
  sqliteDb = new DatabaseSync(file);
  sqliteDb.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS tasks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'todo' CHECK (status IN ('todo', 'in_progress', 'done')),
      priority TEXT NOT NULL DEFAULT 'medium' CHECK (priority IN ('low', 'medium', 'high')),
      due_date TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_tasks_user_id ON tasks(user_id);
    CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
  `);
  return Promise.resolve();
}

function publicUser(row) {
  if (!row) return null;
  return { id: row.id, username: row.username, email: row.email, role: row.role, created_at: row.created_at };
}

function publicTask(row) {
  if (!row) return null;
  return {
    id: row.id, user_id: row.user_id, title: row.title, description: row.description,
    status: row.status, priority: row.priority, due_date: row.due_date,
    created_at: row.created_at, updated_at: row.updated_at,
  };
}

async function createUser({ username, email, password_hash, role }) {
  const now = new Date().toISOString();
  const safeRole = role === 'admin' ? 'admin' : 'user';
  if (usePostgres) {
    const res = await pgPool.query(
      'INSERT INTO users (username, email, password_hash, role, created_at) VALUES ($1,$2,$3,$4,$5) RETURNING *',
      [username, email, password_hash, safeRole, now],
    );
    return publicUser(res.rows[0]);
  }
  const info = sqliteDb.prepare(
    'INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?,?,?,?,?)',
  ).run(username, email, password_hash, safeRole, now);
  return publicUser(await findUserById(Number(info.lastInsertRowid)));
}

async function findUserByUsername(username) {
  if (usePostgres) {
    const res = await pgPool.query('SELECT * FROM users WHERE username = $1', [username]);
    return res.rows[0] || null; // includes password_hash: only used by login
  }
  return sqliteDb.prepare('SELECT * FROM users WHERE username = ?').get(username) || null;
}

async function findUserByEmail(email) {
  if (usePostgres) {
    const res = await pgPool.query('SELECT * FROM users WHERE email = $1', [email]);
    return res.rows[0] || null;
  }
  return sqliteDb.prepare('SELECT * FROM users WHERE email = ?').get(email) || null;
}

async function findUserById(id) {
  const n = Number(id);
  if (!Number.isInteger(n)) return null;
  if (usePostgres) {
    const res = await pgPool.query('SELECT * FROM users WHERE id = $1', [n]);
    return res.rows[0] || null;
  }
  return sqliteDb.prepare('SELECT * FROM users WHERE id = ?').get(n) || null;
}

async function listUsers() {
  if (usePostgres) {
    const res = await pgPool.query('SELECT * FROM users ORDER BY id ASC');
    return res.rows.map(publicUser);
  }
  return sqliteDb.prepare('SELECT * FROM users ORDER BY id ASC').all().map(publicUser);
}

async function countAdmins() {
  if (usePostgres) {
    const res = await pgPool.query("SELECT COUNT(*)::int AS c FROM users WHERE role = 'admin'");
    return res.rows[0].c;
  }
  return sqliteDb.prepare("SELECT COUNT(*) AS c FROM users WHERE role = 'admin'").get().c;
}

async function createTask({ user_id, title, description, status, priority, due_date }) {
  const now = new Date().toISOString();
  const desc = description ?? '';
  const st = status || 'todo';
  const pr = priority || 'medium';
  if (usePostgres) {
    const res = await pgPool.query(
      'INSERT INTO tasks (user_id, title, description, status, priority, due_date, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *',
      [user_id, title, desc, st, pr, due_date || null, now, now],
    );
    return publicTask(res.rows[0]);
  }
  const info = sqliteDb.prepare(
    'INSERT INTO tasks (user_id, title, description, status, priority, due_date, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)',
  ).run(user_id, title, desc, st, pr, due_date || null, now, now);
  return getTaskById(Number(info.lastInsertRowid));
}

async function getTaskById(id) {
  const n = Number(id);
  if (!Number.isInteger(n)) return null;
  if (usePostgres) {
    const res = await pgPool.query('SELECT * FROM tasks WHERE id = $1', [n]);
    return publicTask(res.rows[0] || null);
  }
  return publicTask(sqliteDb.prepare('SELECT * FROM tasks WHERE id = ?').get(n));
}

// Filters: { userId (null = all, admin only), q, status, priority, limit, offset }
async function listTasks({ userId, q, status, priority, limit, offset }) {
  const lim = Math.min(Math.max(Number(limit) || 50, 1), 100);
  const off = Math.max(Number(offset) || 0, 0);
  if (usePostgres) {
    const conds = [];
    const params = [];
    if (userId != null) { params.push(userId); conds.push(`user_id = $${params.length}`); }
    if (status) { params.push(status); conds.push(`status = $${params.length}`); }
    if (priority) { params.push(priority); conds.push(`priority = $${params.length}`); }
    if (q) { params.push(`%${q}%`); conds.push(`(title ILIKE $${params.length} OR description ILIKE $${params.length})`); }
    const where = conds.length ? `WHERE ${conds.join(' AND ')}` : '';
    params.push(lim, off);
    const res = await pgPool.query(
      `SELECT * FROM tasks ${where} ORDER BY id DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    return res.rows.map(publicTask);
  }
  const conds = [];
  const params = [];
  if (userId != null) { conds.push('user_id = ?'); params.push(userId); }
  if (status) { conds.push('status = ?'); params.push(status); }
  if (priority) { conds.push('priority = ?'); params.push(priority); }
  if (q) { conds.push('(title LIKE ? OR description LIKE ?)'); params.push(`%${q}%`, `%${q}%`); }
  const where = conds.length ? `WHERE ${conds.join(' AND ')}` : '';
  const rows = sqliteDb.prepare(
    `SELECT * FROM tasks ${where} ORDER BY id DESC LIMIT ? OFFSET ?`,
  ).all(...params, lim, off);
  return rows.map(publicTask);
}

async function updateTask(id, fields) {
  const existing = await getTaskById(id);
  if (!existing) return null;
  const now = new Date().toISOString();
  const next = {
    title: fields.title !== undefined ? fields.title : existing.title,
    description: fields.description !== undefined ? fields.description : existing.description,
    status: fields.status !== undefined ? fields.status : existing.status,
    priority: fields.priority !== undefined ? fields.priority : existing.priority,
    due_date: fields.due_date !== undefined ? fields.due_date : existing.due_date,
  };
  if (usePostgres) {
    const res = await pgPool.query(
      'UPDATE tasks SET title=$1, description=$2, status=$3, priority=$4, due_date=$5, updated_at=$6 WHERE id=$7 RETURNING *',
      [next.title, next.description, next.status, next.priority, next.due_date || null, now, existing.id],
    );
    return publicTask(res.rows[0]);
  }
  sqliteDb.prepare(
    'UPDATE tasks SET title=?, description=?, status=?, priority=?, due_date=?, updated_at=? WHERE id=?',
  ).run(next.title, next.description, next.status, next.priority, next.due_date || null, now, existing.id);
  return getTaskById(existing.id);
}

async function deleteTask(id) {
  const existing = await getTaskById(id);
  if (!existing) return false;
  if (usePostgres) {
    await pgPool.query('DELETE FROM tasks WHERE id = $1', [existing.id]);
  } else {
    sqliteDb.prepare('DELETE FROM tasks WHERE id = ?').run(existing.id);
  }
  return true;
}

async function closeDb() {
  if (usePostgres && pgPool) { await pgPool.end(); pgPool = null; }
  if (sqliteDb) { sqliteDb.close(); sqliteDb = null; }
}

module.exports = {
  usePostgres, initDb, createUser, findUserByUsername, findUserByEmail, findUserById,
  listUsers, countAdmins, createTask, getTaskById, listTasks, updateTask, deleteTask,
  closeDb, publicUser, publicTask,
};
