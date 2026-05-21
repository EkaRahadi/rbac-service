# rbac-service

[![Go Version](https://img.shields.io/badge/go-1.25-00ADD8?logo=go)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![CI](https://github.com/EkaRahadi/rbac-service/actions/workflows/ci.yml/badge.svg)](https://github.com/EkaRahadi/rbac-service/actions/workflows/ci.yml)

A pure authorization microservice: fine-grained RBAC over RS256-signed JWTs.

---

## What is this?

`rbac-service` is a **pure authorization service**. It owns roles and permissions, and answers one question: _is user X allowed to do Y on Z?_ It does not own users, passwords, sessions, or token issuance. Those belong to `user_service`. A valid RS256 JWT issued by `user_service` is the only identity proof `rbac-service` accepts.

Permissions are modeled as `(resource, action)` tuples (`orders:create`, `invoices:approve`, `reports:read`), composable into roles and evaluated per request. This is closer to **permission-based access control (PBAC)** than the classic "user has admin role → bypass everything" RBAC pattern, while staying as ergonomic as RBAC. Any service in your ecosystem can call `POST /check` to make authorization decisions without importing any shared library.

---

## Architecture

```
┌─────────────┐     login/register      ┌──────────────┐
│   Client    │ ──────────────────────► │ user_service │  owns users
│             │ ◄──────────────────────  └──────────────┘   issues JWT (RS256)
│             │     JWT (RS256)
│             │
│             │   Authorization header  ┌──────────────────────────────────┐
│             │ ──────────────────────► │         rbac_service             │
│             │                         │  • validates JWT via public key  │
│  service_X  │   internal /check call  │  • owns roles & permissions      │
│             │ ──────────────────────► │  • POST /check → {allowed: bool} │
└─────────────┘                         └──────────────────────────────────┘
```

`rbac-service` holds the **public key only**. It can verify tokens but never issue them.

---

## Quick Start

**Prerequisites:** Go 1.25+, Docker, [`swag`](https://github.com/swaggo/swag) CLI (only needed to regenerate docs).

```bash
git clone https://github.com/EkaRahadi/rbac-service
cd rbac-service
cp .env.example .env
make gen-keys          # generates keys/private.pem (gitignored) + keys/public.pem
docker compose up -d postgres
make run               # auto-applies migrations on startup, then starts the server
```

`make migrate` is optional; the server runs migrations automatically at startup.

After `make run`:

| Endpoint | URL |
|---|---|
| API | `http://localhost:8080/api/v1` |
| Swagger UI | `http://localhost:8080/docs/index.html` |
| Health | `http://localhost:8080/api/v1/health` |

Seed the database with 10 built-in permissions and a super-admin role:

```bash
# Add to .env (or export) before seeding to bootstrap the first admin:
# SEED_ADMIN_USER_ID=01J...   ← ULID from user_service
make seed
```

`SEED_ADMIN_USER_ID` is optional. When set, `make seed` pre-assigns the super-admin role to that user idempotently. This is the only safe way to grant the first admin without a direct DB insert.

---

## API Reference

| Method | Path | Auth | Permission required |
|--------|------|------|---------------------|
| GET | `/api/v1/health` | - | - |
| POST | `/api/v1/check` | JWT | - |
| GET | `/api/v1/me/permissions` | JWT | - |
| GET | `/api/v1/me/roles` | JWT | - |
| GET | `/api/v1/roles` | JWT | `roles:read` |
| POST | `/api/v1/roles` | JWT | `roles:create` |
| GET | `/api/v1/roles/{id}` | JWT | `roles:read` |
| PATCH | `/api/v1/roles/{id}` | JWT | `roles:update` |
| DELETE | `/api/v1/roles/{id}` | JWT | `roles:delete` |
| POST | `/api/v1/roles/{id}/permissions` | JWT | `roles:assign-permissions` |
| DELETE | `/api/v1/roles/{id}/permissions/{permId}` | JWT | `roles:assign-permissions` |
| GET | `/api/v1/permissions` | JWT | `permissions:read` |
| POST | `/api/v1/permissions` | JWT | `permissions:create` |
| GET | `/api/v1/permissions/{id}` | JWT | `permissions:read` |
| DELETE | `/api/v1/permissions/{id}` | JWT | `permissions:delete` |
| GET | `/api/v1/users/{userID}/roles` | JWT | `users:read-roles` |
| POST | `/api/v1/users/{userID}/roles` | JWT | `users:assign-roles` |
| DELETE | `/api/v1/users/{userID}/roles/{roleID}` | JWT | `users:assign-roles` |
| GET | `/docs/*` | - | - |

See the full interactive spec at **`/docs/index.html`**. Try requests directly from the browser after clicking "Authorize" and pasting a JWT.

---

## Design Decisions

### No users table

`user_id` in `user_roles` is `CHAR(26)` with no foreign key. The service trusts the ULID embedded inside a JWT signed by `user_service`. Adding a local users table would introduce a sync problem between two services: if a user is deleted in `user_service`, a cached row in `rbac-service` would need to be invalidated. Skipping the table entirely avoids the coupling and the sync surface area.

### RS256 over HS256

Asymmetric signing means `rbac-service` holds only the public key. A full compromise of `rbac-service` cannot be used to mint new tokens or escalate privileges. With HS256, every service that holds the shared secret can sign for any user identity, making lateral movement trivial.

### `/check` always returns HTTP 200

The authorization decision lives in `{ "allowed": bool }`, not in the HTTP status code. This separates two orthogonal concerns: "did the check run correctly?" (HTTP 200) vs. "is the caller allowed to do the thing?" (the boolean). Callers can distinguish a denied request from a service outage, and logging is uniform across granted and denied checks.

### Raw SQL over ORM

Every query is a grep away. No migration surprises from struct-tag changes or ORM version bumps. The permission-check query (`SELECT EXISTS(... JOIN user_roles ... JOIN role_permissions ... JOIN permissions ...)`) is one indexed lookup that an ORM might decompose into multiple round-trips or generate a suboptimal plan for.

### ULID over UUID

ULIDs are 26-character Crockford base-32 strings that encode a millisecond timestamp prefix. They sort lexicographically in insertion order, keeping B-tree indexes packed and avoiding the page fragmentation that random UUIDs cause. No PostgreSQL extension (`pgcrypto`, `uuid-ossp`) is required; ULID generation is pure Go.

### Single EXISTS query for the permission check

```sql
SELECT EXISTS (
  SELECT 1
  FROM   user_roles       ur
  JOIN   role_permissions rp ON rp.role_id       = ur.role_id
  JOIN   permissions      p  ON p.id             = rp.permission_id
  WHERE  ur.user_id  = $1
  AND    p.resource  = $2
  AND    p.action    = $3
)
```

One indexed join. O(1) regardless of how many roles or permissions a user has. The query short-circuits as soon as any matching row is found; PostgreSQL does not need to count all matching rows.

---

## Example Curl Commands

```bash
# 1. Generate RS256 keys (writes keys/private.pem + keys/public.pem)
make gen-keys

# 2. Check a permission for the caller
# Replace $TOKEN with a JWT signed by user_service
curl -s -X POST \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"resource":"invoices","action":"approve"}' \
  http://localhost:8080/api/v1/check
# → {"success":true,"data":{"allowed":true,"resource":"invoices","action":"approve","user_id":"01J..."}}

# 3. List your own roles
curl -s -H "Authorization: Bearer $TOKEN" \
  http://localhost:8080/api/v1/me/roles

# 4. List all permissions (requires permissions:read)
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://localhost:8080/api/v1/permissions

# 5. Assign a role to a user (requires users:assign-roles)
curl -s -X POST \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"role_id":"01J0ROLEULID..."}' \
  http://localhost:8080/api/v1/users/01J0USERULD.../roles
```

For a full interactive API explorer, open **`http://localhost:8080/docs/index.html`**: every endpoint is documented with request/response schemas and supports "Try it out" after authorizing with a Bearer token.

---

## Development

```bash
make test                # unit tests (no Docker required)
make test-integration    # integration tests against a testcontainers postgres
make test-all            # both
make docs                # regenerate docs/ from swag annotations
make build               # produce bin/api
```
