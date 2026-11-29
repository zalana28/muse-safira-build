// services/tasks.js — task business logic.
// Ownership is enforced HERE, in the service layer, not only in the routes:
// a non-admin user may only read / update / delete tasks whose user_id is
// their own id. Admins may act on any task. The routes pass req.user in
// and translate the service's { ok:false, status } into HTTP responses.
const db = require('../db');

function canAccess(task, user) {
if (!task || !user) return false;
return user.role === 'admin' || task.user_id === user.id;
}

async function createTaskForUser(user, fields) {
const task = await db.createTask({
user_id: user.id,
title: fields.title.trim(),
description: fields.description !== undefined ? fields.description : '',
status: fields.status,
priority: fields.priority,
due_date: fields.due_date,
});
return { ok: true, status: 201, task };
}

async function getTaskForUser(user, id) {
const task = await db.getTaskById(id);
if (!task) return { ok: false, status: 404, error: 'not_found', message: 'Task not found' };
if (!canAccess(task, user)) return { ok: false, status: 403, error: 'forbidden', message: 'You do not own this task' };
return { ok: true, status: 200, task };
}

async function listTasksForUser(user, filters) {
// Regular users see only their own tasks; admins see all (optionally
// filtered by user_id in the route, validated there).
const userId = user.role === 'admin' ? (filters.userId ?? null) : user.id;
const tasks = await db.listTasks({ ...filters, userId });
return { ok: true, status: 200, tasks };
}

async function updateTaskForUser(user, id, fields) {
const found = await getTaskForUser(user, id);
if (!found.ok) return found;
const cleaned = {};
if (fields.title !== undefined) cleaned.title = fields.title.trim();
if (fields.description !== undefined) cleaned.description = fields.description;
if (fields.status !== undefined) cleaned.status = fields.status;
if (fields.priority !== undefined) cleaned.priority = fields.priority;
if (fields.due_date !== undefined) cleaned.due_date = fields.due_date;
const task = await db.updateTask(id, cleaned);
return { ok: true, status: 200, task };
}

async function deleteTaskForUser(user, id) {
const found = await getTaskForUser(user, id);
if (!found.ok) return found;
await db.deleteTask(id);
return { ok: true, status: 200, task: found.task };
}

module.exports = { canAccess, createTaskForUser, getTaskForUser, listTasksForUser, updateTaskForUser, deleteTaskForUser };