# @omnituum/secure-intake-cloudflare

Cloudflare Pages + D1 backend for encrypted intake submissions.

**Server complement to [@omnituum/secure-intake-client](https://github.com/Omnituum/secure-intake-client).**

## Core Invariant

**The server stores ciphertext ONLY.**

- Server **never** decrypts payloads (no private key)
- Server **never** recomputes ID (trusts client hash)
- Server **never** logs plaintext (impossible - no key)
- Encrypted JSON blob stored verbatim in D1
- Deduplication via `UNIQUE(id)` constraint

## Threat Model

```
┌─────────────────┐          ┌─────────────────┐
│   Browser       │          │   Cloudflare    │
│   (Client)      │   POST   │   Pages + D1    │
│                 │ ───────► │                 │
│  - Encrypts     │  { v,    │  - Validates    │
│  - Hashes ID    │    id,   │  - Stores       │
│                 │   enc }  │  - Dedupes      │
└─────────────────┘          └─────────────────┘
        │                            │
        │ Holds keys                 │ No keys
        │ Sees plaintext             │ Sees ciphertext only
        ▼                            ▼
   PII visible                  PII opaque
```

**Trust boundary:** All sensitive data is encrypted before leaving the browser. The server is a "dumb pipe" that stores and deduplicates ciphertext.

## Quick Start

### Bootstrap (Interactive)

```bash
npm install
npm run bootstrap
```

This will:
1. Create D1 database
2. Run schema migration
3. Configure secrets
4. Guide you through deployment

### Manual Setup

```bash
# 1. Create D1 database
wrangler d1 create intake-db

# 2. Update wrangler.toml with database_id

# 3. Run migration
wrangler d1 execute intake-db --file migrations/0001_create_intake_requests.sql --remote

# 4. Create Pages project
wrangler pages project create secure-intake

# 5. Set secrets
echo "https://your-app.com" | wrangler pages secret put ALLOWED_ORIGINS --project-name secure-intake
echo "$(openssl rand -hex 32)" | wrangler pages secret put INTAKE_IP_SALT --project-name secure-intake

# 6. Deploy
wrangler pages deploy --project-name secure-intake
```

### Local Development

```bash
# Create .dev.vars
cat > .dev.vars << EOF
ALLOWED_ORIGINS=http://localhost:3000,http://localhost:5173
INTAKE_IP_SALT=$(openssl rand -hex 32)
EOF

# Initialize local D1
npm run db:init

# Start dev server
npm run dev

# Run smoke test
npm run smoke
```

## API

### `POST /api/intake`

Submit an encrypted intake request.

**Request:**
```json
{
  "v": "loggie.intake.v1",
  "id": "abc123...64-char-hex...",
  "encrypted": "{\"x25519Ciphertext\":\"...\",\"kyberCiphertext\":\"...\",\"nonce\":\"...\",\"ciphertext\":\"...\"}"
}
```

**Success Response (201 Created):**
```json
{
  "ok": true,
  "id": "abc123...",
  "status": "created"
}
```

**Duplicate Response (200 OK):**
```json
{
  "ok": true,
  "id": "abc123...",
  "status": "duplicate"
}
```

**Error Response (4xx/5xx):**
```json
{
  "ok": false,
  "error": "Description of error"
}
```

### Response Codes

| Code | Meaning |
|------|---------|
| 201  | Created - new submission stored |
| 200  | Duplicate - ID already exists |
| 400  | Bad Request - validation failed |
| 405  | Method Not Allowed - not POST |
| 413  | Payload Too Large |
| 415  | Unsupported Media Type - not JSON |
| 422  | Post-quantum encryption required (when `REQUIRE_PQC` on) |
| 429  | Too Many Requests - rate limited |
| 500  | Server Error |

## Environment Variables

### Required

| Variable | Description |
|----------|-------------|
| `ALLOWED_ORIGINS` | Comma-separated list of allowed CORS origins. Exact match only (no wildcards in URLs). |
| `INTAKE_IP_SALT` | Secret salt for hashing client IPs. Generate with `openssl rand -hex 32`. |

### Optional

| Variable | Default | Description |
|----------|---------|-------------|
| `MAX_BODY_BYTES` | `65536` (64KB) | Maximum request body size |
| `ALLOWED_VERSIONS` | `loggie.intake.v1` | Comma-separated list of allowed wire protocol versions |
| `REQUIRE_PQC` | `true` | Post-quantum enforcement (fail closed). Only v2 hybrid envelopes accepted unless set to `false` |
| `INTAKE_ID_SECRET` | *(none)* | Secret for deriving non-invertible stored ids (HMAC of the content hash). Recommended in production |
| `RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_SEC` | `10` / `60` | Server-side rate limit per (IP+origin) |

## Abuse Prevention

Spam/abuse is handled server-side by:

1. **Post-quantum enforcement** (`REQUIRE_PQC`, default on) — only valid v2 hybrid envelopes are accepted.
2. **Rate limiting** (`RATE_LIMIT_MAX` per `RATE_LIMIT_WINDOW_SEC`, keyed by salted IP+origin, fail-closed) — see [SECURITY.md](./SECURITY.md#rate-limiting). Run migration `0003` first.
3. **CORS** allow-list (`ALLOWED_ORIGINS`) and Cloudflare edge protections.

> **Note:** an earlier browser-facing `INTAKE_HMAC_SECRET` / `X-Intake-HMAC` feature was **removed**. It was never used by the browser client (which cannot hold a shared secret without exposing it, so it provided no real authentication), and enabling it silently rejected all browser submissions. Its abuse-prevention role is now filled by the PQC gate and the rate limiter above.

## D1 Schema

```sql
CREATE TABLE intake_requests (
  id TEXT PRIMARY KEY,           -- Client-provided BLAKE3 hash
  v TEXT NOT NULL,               -- Wire protocol version
  encrypted_json TEXT NOT NULL,  -- Encrypted payload (ciphertext)
  received_at TEXT NOT NULL,     -- ISO 8601 timestamp
  ip_hash TEXT,                  -- Hashed client IP
  ua TEXT,                       -- User agent
  ref TEXT                       -- Referrer
);
```

## CORS

- Only origins in `ALLOWED_ORIGINS` receive `Access-Control-Allow-Origin`
- All responses include `Vary: Origin`
- OPTIONS preflight handled automatically

## Validation

The server validates:
- HTTP method is POST
- Content-Type is application/json
- Body size within limits
- Required fields: `v`, `id`, `encrypted`
- `v` is in allowed versions list
- `id` is 64-character hex string (BLAKE3 hash format)

## Privacy

- Client IPs are hashed with a secret salt before storage
- Raw IPs are never stored or logged
- User agent and referrer stored for operational use (can be disabled by modifying handler)

## Security

See [SECURITY.md](./SECURITY.md) for:
- Detailed security model
- Rate limiting recommendations
- Cloudflare WAF configuration

## Cloudflare Deployment Checklist

When deploying to Cloudflare Pages:

1. **Create D1 database and get the `database_id`**
   ```bash
   wrangler d1 create intake-db
   ```

2. **Update `wrangler.toml`** with the correct `database_id`

3. **Set secrets at the Pages project scope:**
   ```bash
   wrangler pages secret put ALLOWED_ORIGINS --project-name secure-intake
   wrangler pages secret put INTAKE_IP_SALT --project-name secure-intake
   wrangler pages secret put INTAKE_ID_SECRET --project-name secure-intake   # recommended
   # Admin API (Cloudflare Access JWT verification):
   wrangler pages secret put ACCESS_AUD --project-name secure-intake
   wrangler pages secret put ACCESS_TEAM_DOMAIN --project-name secure-intake
   ```

4. **Run migrations** (including the rate-limit table):
   ```bash
   npm run db:migrate:remote
   npm run db:migrate:ratelimit:remote
   ```

5. **Verify D1 binding** is attached in the deployed environment. Pages sometimes needs a redeploy after binding changes:
   ```bash
   wrangler pages deploy --project-name secure-intake
   ```

6. **Run smoke test against production:**
   ```bash
   node scripts/smoke-post.mjs https://your-project.pages.dev
   ```

## License

MIT
