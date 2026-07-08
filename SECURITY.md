# Security Policy

## Core Security Model

### Ciphertext-Only Boundary

This server implements a **ciphertext-only storage boundary**:

1. **No plaintext storage** - All submitted data is pre-encrypted by the client
2. **No decryption capability** - Server has no access to private keys
3. **No plaintext logging** - Server cannot log what it cannot read
4. **Verbatim storage** - Encrypted payload stored exactly as received

### Trust Model

| Component | Trust Level | Has Access To |
|-----------|-------------|---------------|
| Client browser | Full | Plaintext, encryption keys |
| This server | Minimal | Ciphertext, metadata only |
| D1 database | Minimal | Ciphertext, metadata only |
| Cloudflare | Infrastructure | Encrypted traffic in transit |

### What the Server Stores

```
┌─────────────────────────────────────────────────────────────┐
│ intake_requests table                                       │
├─────────────────────────────────────────────────────────────┤
│ id              │ Client-provided hash (not PII)            │
│ v               │ Protocol version (not PII)                │
│ encrypted_json  │ CIPHERTEXT ONLY - opaque to server        │
│ received_at     │ Timestamp (operational)                   │
│ ip_hash         │ Hashed IP (privacy-preserving)            │
│ ua              │ User agent (operational)                  │
│ ref             │ Referrer (operational)                    │
└─────────────────────────────────────────────────────────────┘
```

## Admin Security

### Authentication Layers

1. **Cloudflare Access (SSO)**: All `/admin/*` and `/api/admin/*` routes are protected by Cloudflare Access. Users must authenticate via SSO before reaching any admin content.

2. **Cryptographic Access JWT verification**: Admin API requests must carry a valid `Cf-Access-Jwt-Assertion` token. The server verifies its RS256 signature against the team's published JWKS and checks issuer, audience (the Access application AUD tag), and expiry — then derives the operator email from the **verified JWT claims**, not the spoofable `cf-access-authenticated-user-email` header. The verified email is checked against the `ADMIN_EMAILS` allowlist. This **fails closed**: if `ACCESS_AUD` and the team domain (`ACCESS_TEAM_DOMAIN` or `ACCESS_JWKS_URL`) are not configured, or the assertion is missing/invalid, the request is rejected. This means the admin API is not protected by the edge Access policy alone — it independently proves the request transited Access, so hitting a `*.pages.dev` origin outside the Access app does not bypass it.

### Local-Only Decryption

The admin UI decrypts submissions **entirely in the browser**:

- The operator loads their identity key file from disk via the browser File API
- The key is stored **only in JavaScript memory** (never localStorage, sessionStorage, or IndexedDB)
- Decryption uses tweetnacl (X25519 + NaCl secretbox) and `@noble/post-quantum` `ml_kem1024` (ML-KEM-1024, FIPS 203) — the same ML-KEM the client encrypts with
- Decrypted plaintext exists only in browser memory and is never sent to any server
- The key is cleared when the page closes or via the "Clear key" button

### Post-Quantum Enforcement

The intake endpoint enforces post-quantum encryption **fail-closed**. With `REQUIRE_PQC` on (the default — it is on unless explicitly set to `false`/`0`/`no`/`off`), a submission is accepted only if it is a **v2 hybrid** envelope (`omnituum.hybrid.v2`, suite `x25519+mlkem1024`) **and** the client attests `pqcUsed: true`. The envelope's own declared suite/version is authoritative — a spoofed `pqcUsed: true` on a classical envelope is still rejected, and a v2 envelope without the attestation is also rejected (both signals required).

Classical-only (`x25519`) and legacy OR-hybrid (`omnituum.hybrid.v1`) submissions are rejected with a generic `422 Post-quantum encryption required`; the server logs only a sanitized code and envelope metadata (`{event, code, envelopeVersion, suite, idPrefix}`) — never ciphertext or payload. Set `REQUIRE_PQC="false"` only for migration/dev when accepting legacy classical submissions is intentional. This closes the silent-downgrade path: a client (or attacker) that induces the classical fallback cannot have that submission persisted under a PQC deployment.

### Notifications

When `NOTIFY_WEBHOOK_URL` is configured, new submissions trigger a webhook with **metadata only** (`{id, v, received_at}`). Zero plaintext is included. Webhook failure never fails the intake.

### Admin Response Headers

All admin API responses include `Cache-Control: no-store`.

### Audit Trail

Admin actions (view, mark-processed, note updates) are logged to the `intake_events` table with actor email and timestamp.

## CORS Allowlist

The server enforces a strict CORS allowlist:

- Only origins explicitly listed in `ALLOWED_ORIGINS` receive CORS headers
- Requests from unlisted origins will fail browser CORS checks
- Use specific origins in production (avoid `*`)

**Recommended configuration:**
```
ALLOWED_ORIGINS=https://your-app.com,https://www.your-app.com
```

## Rate Limiting

The server enforces **application-level rate limiting** on `/api/intake`, in addition to any edge protections. It is a fixed-window limiter backed by D1 (table `intake_rate_limits`, migration `0003`), keyed by a salted `SHA-256(IP + origin)` hash — no raw IP is stored. The counter is incremented atomically (`INSERT … ON CONFLICT … RETURNING count`), checked before the body is read so floods are cheap to reject, and stale windows are pruned opportunistically.

- **Config:** `RATE_LIMIT_MAX` (default 10), `RATE_LIMIT_WINDOW_SEC` (default 60), `RATE_LIMIT_DISABLED` (dev), `RATE_LIMIT_FAIL_OPEN` (dev).
- **Fail closed:** if the client cannot be keyed (no IP) or the D1 store errors, the request is **denied** with a generic `429` unless `RATE_LIMIT_FAIL_OPEN="true"`.
- **Logging:** rejections log only a sanitized `{event, code, bucketPrefix}` — never the raw IP, ciphertext, or payload.

Run migration `0003` before enabling: `npm run db:migrate:ratelimit:remote`.

This is a per-instance limiter (each D1 write is durable, so counts are shared across isolates via D1). It complements — does not replace — Cloudflare's edge protections below.

### Recommended Cloudflare WAF Rules (defense-in-depth)

1. **Rate Limiting Rule** (Cloudflare Dashboard → Security → WAF → Rate limiting rules)
   ```
   When: URI Path equals "/api/intake"
   And: Request Method equals "POST"
   Rate: 10 requests per minute per IP
   Action: Block for 1 hour
   ```

2. **Bot Protection** (if on Pro+ plan)
   - Enable Bot Fight Mode
   - Challenge suspected bots

3. **Geographic Restrictions** (if applicable)
   - Block countries where you don't operate

### Client-Side Rate Limiting

The companion client (`@omnituum/secure-intake-client`) also implements client-side rate limiting for UX, but that is **not** a security boundary — the server-side limiter above is the enforced one.

## Input Validation

The server validates all inputs before storage:

| Field | Validation |
|-------|------------|
| `v` | Must be in `ALLOWED_VERSIONS` list |
| `id` | Must be 64-character hex string (normalized to lowercase) |
| `encrypted` | Must be string or object, within size limit |
| Body size | True byte-length enforcement via `arrayBuffer()` (not `Content-Length`) |
| User-Agent | Clamped to 512 bytes |
| Referer | Clamped to 1024 bytes |

**ID Normalization:** IDs are normalized to lowercase before storage and comparison. This prevents `ABC...` vs `abc...` bypass of `UNIQUE(id)` constraint.

Invalid requests are rejected with 400 status before any database write.

## Abuse Prevention (formerly HMAC)

A previous `INTAKE_HMAC_SECRET` / `X-Intake-HMAC` request-authentication feature has been **removed**. A browser client cannot hold a shared HMAC secret without exposing it in shipped JavaScript, so it provided no real authentication; and because the client never actually sent the header, enabling the secret silently rejected every browser submission. Its intended abuse-prevention role is now served by:

- **Post-quantum enforcement** (`REQUIRE_PQC`) — only valid v2 hybrid envelopes are accepted (see above).
- **Server-side rate limiting** (see [Rate Limiting](#rate-limiting)).
- **CORS** origin allow-list and Cloudflare edge protections.

A genuine server-to-server integration that needs request authentication should use a real asymmetric signature (or mTLS / an Access service token), not a browser-embedded shared secret.

## IP Privacy

Client IPs are **never** stored in plaintext:

1. IP is hashed with `INTAKE_IP_SALT` using SHA-256
2. Only the hash is stored
3. The salt must be kept secret
4. Without the salt, hashes cannot be reversed to IPs

**Important:** Rotate `INTAKE_IP_SALT` periodically if IP correlation over time is a concern.

## Error Handling

Error responses are designed to avoid information leakage:

- Generic error messages (no stack traces)
- No internal state exposure
- Database errors return "Database error" only
- Validation errors indicate which field failed (safe for debugging)

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability:

1. **Do not** open a public GitHub issue
2. Email: security@omnituum.com
3. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact

We aim to acknowledge reports within 48 hours.

## Incident Response

In case of a security incident:

1. The ciphertext-only design limits exposure - server compromise does not expose plaintext PII
2. Rotate `INTAKE_IP_SALT` to invalidate IP hashes
3. Review Cloudflare access logs for suspicious activity
4. Notify affected parties per applicable regulations

## Compliance Notes

This architecture supports compliance with:

- **GDPR**: Minimization via encryption, IP hashing
- **CCPA**: No plaintext PII storage
- **HIPAA**: Ciphertext-only storage (verify with counsel)

**Note:** Compliance depends on your overall system, not just this component. Consult legal counsel for your specific requirements.
