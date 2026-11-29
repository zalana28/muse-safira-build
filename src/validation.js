// validation.js — input validation for every endpoint.
// Each validator returns an array of human-readable problems; empty = valid.
// The handlers turn a non-empty array into 400 { error: 'validation_error', details }.
const STATUSES = ['todo', 'in_progress', 'done'];
const PRIORITIES = ['low', 'medium', 'high'];
const ROLES = ['admin', 'user'];

function isNonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

function isValidEmail(v) {
  return typeof v === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
}

function isValidDateString(v) {
  if (typeof v !== 'string') return false;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(v)) return false;
  const d = new Date(`${v}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === v;
}

function isValidId(v) {
  const n = Number(v);
  return Number.isInteger(n) && n > 0;
}

function validateRegister(body) {
  const errors = [];
  if (!body || typeof body !== 'object') return ['body must be a JSON object'];
  if (!isNonEmptyString(body.username) || body.username.trim().length < 3 || body.username.trim().length > 30) {
    errors.push('username must be 3-30 characters');
  } else if (!/^[A-Za-z0-9_]+$/.test(body.username.trim())) {
    errors.push('username may contain only letters, numbers and underscore');
  }
  if (!isValidEmail(body.email)) errors.push('email must be a valid email address');
  if (typeof body.password !== 'string' || body.password.length < 8) {
    errors.push('password must be at least 8 characters');
  }
  return errors;
}

function validateLogin(body) {
  const errors = [];
  if (!body || typeof body !== 'object') return ['body must be a JSON object'];
  if (!isNonEmptyString(body.username)) errors.push('username is required');
  if (typeof body.password !== 'string' || body.password.length === 0) errors.push('password is required');
  return errors;
}

function validateAdminCreateUser(body) {
  const errors = validateRegister(body);
  if (!body || typeof body !== 'object') return errors;
  if (body.role !== undefined && !ROLES.includes(body.role)) errors.push('role must be admin or user');
  return errors;
}

function validateTaskCreate(body) {
  const errors = [];
  if (!body || typeof body !== 'object') return ['body must be a JSON object'];
  if (!isNonEmptyString(body.title)) errors.push('title is required');
  else if (body.title.trim().length > 200) errors.push('title must be at most 200 characters');
  if (body.description !== undefined && (typeof body.description !== 'string' || body.description.length > 2000)) {
    errors.push('description must be a string of at most 2000 characters');
  }
  if (body.status !== undefined && !STATUSES.includes(body.status)) errors.push('status must be todo, in_progress or done');
  if (body.priority !== undefined && !PRIORITIES.includes(body.priority)) errors.push('priority must be low, medium or high');
  if (body.due_date !== undefined && body.due_date !== null && !isValidDateString(body.due_date)) {
    errors.push('due_date must be a valid YYYY-MM-DD date');
  }
  return errors;
}

function validateTaskUpdate(body) {
  const errors = [];
  if (!body || typeof body !== 'object') return ['body must be a JSON object'];
  const keys = ['title', 'description', 'status', 'priority', 'due_date'];
  if (!keys.some((k) => body[k] !== undefined)) errors.push('at least one updatable field is required');
  if (body.title !== undefined) {
    if (!isNonEmptyString(body.title)) errors.push('title must be a non-empty string');
    else if (body.title.trim().length > 200) errors.push('title must be at most 200 characters');
  }
  if (body.description !== undefined && (typeof body.description !== 'string' || body.description.length > 2000)) {
    errors.push('description must be a string of at most 2000 characters');
  }
  if (body.status !== undefined && !STATUSES.includes(body.status)) errors.push('status must be todo, in_progress or done');
  if (body.priority !== undefined && !PRIORITIES.includes(body.priority)) errors.push('priority must be low, medium or high');
  if (body.due_date !== undefined && body.due_date !== null && !isValidDateString(body.due_date)) {
    errors.push('due_date must be a valid YYYY-MM-DD date');
  }
  return errors;
}

function validateTaskQuery(query) {
  const errors = [];
  if (query.status !== undefined && !STATUSES.includes(query.status)) errors.push('status must be todo, in_progress or done');
  if (query.priority !== undefined && !PRIORITIES.includes(query.priority)) errors.push('priority must be low, medium or high');
  if (query.limit !== undefined && (!/^\d+$/.test(query.limit) || Number(query.limit) < 1 || Number(query.limit) > 100)) {
    errors.push('limit must be an integer between 1 and 100');
  }
  if (query.offset !== undefined && (!/^\d+$/.test(query.offset) || Number(query.offset) < 0)) {
    errors.push('offset must be a non-negative integer');
  }
  if (query.q !== undefined && (typeof query.q !== 'string' || query.q.length > 200)) {
    errors.push('q must be a string of at most 200 characters');
  }
  return errors;
}

function validationError(res, details) {
  return res.status(400).json({ error: 'validation_error', message: 'Invalid input', details });
}

module.exports = {
  STATUSES, PRIORITIES, ROLES, isValidId, isValidDateString,
  validateRegister, validateLogin, validateAdminCreateUser,
  validateTaskCreate, validateTaskUpdate, validateTaskQuery, validationError,
};
