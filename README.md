
safira-tasks

Task-management REST API built from scratch in Node.js + Express.

It keeps the API shape of the broken-app example in
zalana28/muse-bench-kit (Express + JSON, GET /health,
POST /login-style auth, GET /admin/users) and fixes its flaws:
passwords are bcrypt-hashed, tokens are signed JWTs, every endpoint
validates input, RBAC and ownership are enforced in the service layer,
and storage is real SQLite (Postgres via DATABASE_URL).

Run (SQLite, default)

Copy .env.example to .env to set JWT_SECRET and PORT.
To create a first admin, set SEED_ADMIN_USERNAME and
SEED_ADMIN_PASSWORD before the first start; the seed runs only
when no admin exists yet.

Run (Postgres, Docker Compose)

The app picks Postgres automatically when DATABASE_URL is set,
otherwise it uses SQLite at SQLITE_PATH (default
./data/safira-tasks.db).

Endpoints

All responses are JSON. Errors are { error, message }, validation
failures add details: [...].

Method	Path	Auth	Notes
GET	/health	—	{ ok: true, db: "sqlite" | "postgres" }
POST	/auth/register	—	{ username, email, password } → 201, role is always user
POST	/auth/login	—	{ username, password } → { token, user }
GET	/auth/me	Bearer	Current user
GET	/admin/users	admin	List users, never includes password_hash
POST	/admin/users	admin	{ username, email, password, role } → 201
GET	/tasks	Bearer	Own tasks; admin sees all. Filters: ?q=&status=&priority=&user_id=&limit=&offset=
POST	/tasks	Bearer	{ title, description?, status?, priority?, due_date? } → 201
GET	/tasks/:id	Bearer + owner/admin	404 if missing, 403 if not yours
PUT / PATCH	/tasks/:id	Bearer + owner/admin	Partial update allowed on PATCH
DELETE	/tasks/:id	Bearer + owner/admin	{ deleted: true, task }

Auth header: Authorization: Bearer <token>.

Validation (every endpoint, 400 on failure):

username: 3–30 chars, letters/numbers/underscore only
email: valid email address
password: at least 8 characters
title: required, 1–200 chars; description: at most 2000 chars
status: todo | in_progress | done; priority: low | medium | high
due_date: YYYY-MM-DD and a real calendar date
id, limit, offset, user_id: positive integers where applicable

Status codes: 200 ok, 201 created, 400 validation, 401 missing/invalid
token or bad login, 403 not admin / not the task owner, 404 not found,
409 username/email already exists, 500 internal error (no stack leaked).

Examples
Tests

Covered: health; register stores a bcrypt hash (not plaintext);
register validation returns 400; login ok and login with wrong
password returns 401; RBAC — regular user gets 403 on
GET /admin/users, admin gets 200; task CRUD plus ownership
(other user gets 403); search and filter (q, status, combined);
task validation returns 400 and missing token returns 401.

Fresh run on 29 November 2026 (Node v24.22.1):

Project layout
Security notes
Passwords are hashed with bcrypt (cost 10) via bcryptjs; the hash
is never returned in any response.
POST /auth/register ignores any role in the body.
JWTs expire after 1 hour; the secret must be set via JWT_SECRET
in production — the built-in dev secret is not for production.
All task queries use parameterised statements; search uses LIKE
with bound parameters, not string interpolation.
No request bodies or headers are logged.