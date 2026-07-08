# Omnituum Secure Intake — Server Architecture & Deployment Reference

> Server-side reference for the encrypted intake backend.
> For the full system architecture and client integration guide, see
> `@omnituum/secure-intake-client/ARCHITECTURE.md`.

## System Overview

This repo is **Layer 2** of a three-layer architecture:

```
  Layer 1: @omnituum/secure-intake-client   (NPM package, browser-side encryption)
       |
       |  POST /api/intake  { v, id, encrypted }
       v
  Layer 2: @omnituum/secure-intake-cloudflare   (THIS REPO)
       |   Cloudflare Pages Functions + D1
       |   Ciphertext-only storage, admin API, audit trail
       |
       v
  Layer 3: Frontend apps (e.g., marketing-pilot)
           Pure static SPAs that import the client library
```

## Core Security Invariant

**This server NEVER decrypts submissions.** It has no access to private keys. It validates the envelope shape, stores ciphertext verbatim in D1, and provides admin APIs for workflow management. Decryption happens exclusively in the operator's browser or offline CLI.

## Request Flow

```
POST /api/intake
  |
  +-- CORS preflight (OPTIONS) --> 204 with Access-Control headers
  |
  +-- Method validation (POST only)
  +-- Content-Type check (application/json)
  +-- Body size check (true byte-length via arrayBuffer)
  +-- JSON parsing
  +-- Envelope validation:
  |     +-- Required fields: v, id, encrypted
  |     +-- ID format: 64-char lowercase hex (BLAKE3)
  |     +-- Version in ALLOWED_VERSIONS
  |     +-- ID normalized to lowercase
  +-- Rate limiting (fixed window, D1, keyed by salted IP+origin; fail closed)
  +-- Encrypted payload size check
  +-- Post-quantum enforcement (REQUIRE_PQC: only v2 hybrid accepted)
  +-- Stored id = HMAC(INTAKE_ID_SECRET, client content hash)
  +-- Client IP hashing (SHA-256 with INTAKE_IP_SALT)
  +-- User-Agent clamping (512 bytes)
  +-- Referrer sanitization (strip query strings)
  +-- D1 INSERT with UNIQUE(id) constraint
  |     +-- Success: 201 { ok: true, id, status: "created" }
  |     +-- Duplicate: 200 { ok: true, id, status: "duplicate" }
  |     +-- DB error: 500 { ok: false, error: "Database error" }
  +-- Optional webhook notification (metadata only, best-effort)
  +-- CORS response headers + Vary: Origin
```

## File Map

```
functions/
  api/
    intake.ts                    POST /api/intake — main submission handler
    admin/
      _middleware.ts             CORS + Cloudflare Access for /api/admin/*
      intake/
        index.ts                 GET /api/admin/intake — list with pagination
        [id].ts                  GET /api/admin/intake/:id — single submission
        [id]/
          mark-processed.ts      POST — mark as processed with optional note
          note.ts                POST — update submission note
          unprocess.ts           POST — revert to "new" status
  _shared/
    admin-auth.ts                Cloudflare Access JWT verification, audit logging

public/
  admin/
    intake/
      index.html                 Operator admin UI (browser-only decryption)

migrations/
  0001_create_intake_requests.sql    D1 schema: core table + indexes
  0002_add_admin_workflow.sql        Admin columns + intake_events audit table

scripts/
  bootstrap.mjs                  Interactive setup: create D1, run migrations, set secrets
  smoke-post.mjs                 Endpoint smoke test (functional)

wrangler.toml                    Pages config, D1 binding, env declarations
```

## D1 Schema

### intake_requests

```sql
CREATE TABLE intake_requests (
  id               TEXT PRIMARY KEY,       -- Client-provided BLAKE3 hash (64-char hex)
  v                TEXT NOT NULL,          -- Wire protocol version
  encrypted_json   TEXT NOT NULL,          -- Ciphertext (stored verbatim)
  received_at      TEXT NOT NULL,          -- ISO 8601
  ip_hash          TEXT,                   -- SHA-256(INTAKE_IP_SALT + ":" + IP)
  ua               TEXT,                   -- User-Agent (clamped 512 bytes)
  ref              TEXT,                   -- Referrer (query stripped, clamped 1024 bytes)
  status           TEXT DEFAULT 'new',     -- 'new' | 'processed'
  processed_at     TEXT,                   -- ISO 8601 when marked processed
  note             TEXT,                   -- Admin notes (max 4096 bytes)
  viewed_at        TEXT                    -- ISO 8601 of first admin view
);

CREATE INDEX idx_intake_received_at ON intake_requests(received_at);
CREATE INDEX idx_intake_status ON intake_requests(status);
```

### intake_events (audit trail)

```sql
CREATE TABLE intake_events (
  rowid     INTEGER PRIMARY KEY AUTOINCREMENT,
  intake_id TEXT NOT NULL REFERENCES intake_requests(id),
  event     TEXT NOT NULL,     -- "viewed", "mark-processed", "note-updated", "unprocessed"
  actor     TEXT,              -- Admin email (from cf-access-authenticated-user-email)
  at        TEXT NOT NULL,     -- ISO 8601
  meta      TEXT               -- Optional JSON metadata
);

CREATE INDEX idx_intake_events_intake_id ON intake_events(intake_id);
CREATE INDEX idx_intake_events_at ON intake_events(at);
```

## Environment Variables

### Required (set via `wrangler pages secret put`)

| Variable           | Description                                    | Example                       |
|--------------------|------------------------------------------------|-------------------------------|
| `ALLOWED_ORIGINS`  | Comma-separated CORS allowlist                 | `https://app.example.com`     |
| `INTAKE_IP_SALT`   | 64-char hex secret for IP hashing              | `openssl rand -hex 32`        |

### Optional

| Variable              | Default              | Description                              |
|-----------------------|----------------------|------------------------------------------|
| `MAX_BODY_BYTES`      | `65536` (64 KB)      | Request body size limit                  |
| `ALLOWED_VERSIONS`    | `loggie.intake.v1`   | Comma-separated protocol versions        |
| `REQUIRE_PQC`         | `true`               | Post-quantum enforcement (fail closed) — only v2 hybrid accepted |
| `INTAKE_ID_SECRET`    | _(none)_             | HMAC secret for non-invertible stored ids (recommended) |
| `RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_SEC` | `10` / `60` | Server-side rate limit per IP+origin |
| `ADMIN_EMAILS`        | _(none)_             | Comma-separated admin email allowlist    |
| `ADMIN_UI_ORIGIN`     | _(none)_             | CORS origin for admin API                |
| `NOTIFY_WEBHOOK_URL`  | _(none)_             | Metadata-only webhook for new submissions |

### Local Development (.dev.vars)

```
ALLOWED_ORIGINS=http://localhost:3000,http://localhost:5173
INTAKE_IP_SALT=<64-char-hex>
```

## Admin API

All admin endpoints are behind Cloudflare Access SSO and the `_middleware.ts` CORS/auth layer.

| Endpoint                                | Method | Description                          |
|-----------------------------------------|--------|--------------------------------------|
| `/api/admin/intake`                     | GET    | List submissions (paginated)         |
| `/api/admin/intake/:id`                 | GET    | Fetch single submission, tracks `viewed_at` |
| `/api/admin/intake/:id/mark-processed`  | POST   | Set status to "processed" with optional note |
| `/api/admin/intake/:id/note`            | POST   | Update note (metadata only)          |
| `/api/admin/intake/:id/unprocess`       | POST   | Revert to "new" status               |

All admin actions are logged in the `intake_events` audit table with actor email and timestamp.

## Admin UI Decryption

The browser-based admin UI at `/admin/intake/index.html`:

1. Operator loads identity key file from disk via File API
2. Key is held in JavaScript memory only (never localStorage, sessionStorage, or IndexedDB)
3. Fetches ciphertext via GET `/api/admin/intake/:id`
4. Decrypts locally using hybrid decryption (X25519 + Kyber)
5. Plaintext exists only in browser memory
6. Key is cleared when page closes or operator clicks "Clear key"

Supported identity key formats:
- Flat: `{ x25519SecHex, kyberSecB64 }`
- Nested: `{ keys: { x25519: { secret }, kyber: { secret } } }`
- Vault: `{ identities: [{ x25519SecHex, kyberSecB64 }] }`

## Deduplication

- Client computes a deterministic BLAKE3 hash as the `id`
- Same form data + same canonicalization = same ID
- D1 enforces `UNIQUE(id)` on INSERT
- Duplicate insertions return `200 { ok: true, status: "duplicate" }` (not an error)
- This makes POST idempotent — safe for retries after network failures

## Security Features

| Feature                 | Implementation                                            |
|-------------------------|-----------------------------------------------------------|
| Ciphertext-only storage | `encrypted_json` stored verbatim; no decryption on server |
| Post-quantum enforcement | `REQUIRE_PQC` (fail closed): only v2 hybrid envelopes accepted |
| Rate limiting           | Server-side fixed-window, salted IP+origin key, fail closed |
| IP privacy              | SHA-256 hashed with secret salt; raw IP never stored      |
| Referrer sanitization   | Query strings stripped to prevent token leakage           |
| User-Agent clamping     | Truncated to 512 bytes                                    |
| CORS                    | Strict allowlist, no wildcards, `Vary: Origin`            |
| Admin access control    | Cloudflare Access SSO + email allowlist                   |
| Audit trail             | `intake_events` table logs all admin actions              |
| Error messages          | Generic (no stack traces, no information leakage)         |

## Deployment

### Bootstrap

```bash
node scripts/bootstrap.mjs
```

Interactive script that:
1. Creates D1 database
2. Runs migrations
3. Updates `wrangler.toml` with `database_id`
4. Creates `.dev.vars` for local development
5. Optionally creates Pages project and sets secrets

### Adding a New Frontend App

When a new app needs to submit to this backend:

1. Add the app's production origin to `ALLOWED_ORIGINS`:
   ```bash
   wrangler pages secret put ALLOWED_ORIGINS
   # https://existing.pages.dev,https://new-app.pages.dev
   ```

2. Ensure the app encrypts with hybrid v2 (ML-KEM-1024 + X25519) so the `REQUIRE_PQC` gate accepts it.

3. No schema changes needed — all forms share the same `intake_requests` table.
   The `v` field and the form's `kind` (inside encrypted payload) distinguish form types.

### Smoke Testing

```bash
# Run full test suite against a deployment
node scripts/smoke-post.mjs https://secure-intake.pages.dev

# Tests: 201 created, 200 duplicate, 400 validation errors, OPTIONS preflight
```

## What This Server Does NOT Do

- Decrypt ciphertext (no private keys available)
- Recompute the BLAKE3 ID (trusts client-computed hash)
- Log plaintext (impossible — no keys)
- Store raw IP addresses (hashed with salt)
- Rate limit at the application layer (delegate to Cloudflare WAF)
- Distinguish form types (all forms use the same table; `kind` is inside ciphertext)
