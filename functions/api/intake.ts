/**
 * POST /api/intake - Encrypted intake submission endpoint
 *
 * Core invariant: Server stores ciphertext ONLY.
 * - Never decrypts
 * - Never recomputes ID
 * - Never logs plaintext (cannot - no key)
 */

interface Env {
  DB: D1Database;
  ALLOWED_ORIGINS?: string;
  INTAKE_IP_SALT?: string;
  MAX_BODY_BYTES?: string;
  ALLOWED_VERSIONS?: string;
  NOTIFY_WEBHOOK_URL?: string; // Optional: metadata-only notification webhook
  // Post-quantum enforcement. Defaults to ON (fail closed): only v2 hybrid
  // envelopes are accepted. Set REQUIRE_PQC="false" ONLY for migration/dev.
  REQUIRE_PQC?: string;
  // Secret for deriving the stored/addressing id from the client's content
  // hash via HMAC. When set, stored ids are non-invertible, blocking offline
  // confirmation/enumeration of submissions. STRONGLY recommended in production.
  INTAKE_ID_SECRET?: string;
  // Server-side rate limiting (fixed-window, D1-backed). Fail closed by default.
  RATE_LIMIT_MAX?: string; // max submissions per window per key (default 10)
  RATE_LIMIT_WINDOW_SEC?: string; // window length in seconds (default 60)
  RATE_LIMIT_DISABLED?: string; // "true" to turn off entirely (dev only)
  RATE_LIMIT_FAIL_OPEN?: string; // "true" to allow on store/key failure (dev only)
}

interface IntakeEnvelope {
  v: string;
  id: string;
  encrypted: string | object;
  pqcUsed?: unknown; // client attestation (not trusted alone — see PQC gate)
}

// ═══════════════════════════════════════════════════════════════════════════
// CONSTANTS
// ═══════════════════════════════════════════════════════════════════════════

const DEFAULT_MAX_BODY_BYTES = 65536; // 64KB
const DEFAULT_ALLOWED_VERSIONS = ["loggie.intake.v1"];
const ID_HEX_REGEX = /^[a-f0-9]{64}$/; // 64-char lowercase hex (BLAKE3)
const MAX_UA_BYTES = 512;
const MAX_REF_BYTES = 1024;

// Post-quantum policy: the only envelope shape that provides real hybrid PQC is
// the v2 AND-combined construction. v1 (classical x25519-only, or the legacy
// OR-hybrid) does not, and is rejected when PQC is required.
const REQUIRE_PQC_DEFAULT = true; // fail closed
const PQC_ENVELOPE_VERSION = "omnituum.hybrid.v2";
const PQC_SUITE = "x25519+mlkem1024";

// Rate limiting (fixed window, D1-backed). Fail closed by default.
const DEFAULT_RATE_LIMIT_MAX = 10;
const DEFAULT_RATE_LIMIT_WINDOW_SEC = 60;

/** Parse a boolean-ish env flag; only explicit true-values enable it. */
function flagEnabled(v: string | undefined): boolean {
  const raw = (v ?? "").trim().toLowerCase();
  return raw === "true" || raw === "1" || raw === "yes" || raw === "on";
}

// ═══════════════════════════════════════════════════════════════════════════
// CORS
// ═══════════════════════════════════════════════════════════════════════════

function getAllowedOrigins(env: Env): Set<string> {
  if (!env.ALLOWED_ORIGINS) return new Set();
  return new Set(
    env.ALLOWED_ORIGINS.split(",")
      .map((o) => o.trim())
      .filter(Boolean)
  );
}

function isOriginAllowed(origin: string | null, env: Env): boolean {
  if (!origin) return false;
  const allowed = getAllowedOrigins(env);
  // Exact match only - no patterns, no includes
  return allowed.has(origin) || allowed.has("*");
}

function corsHeaders(origin: string | null, env: Env): HeadersInit {
  const headers: HeadersInit = {
    Vary: "Origin",
  };
  if (origin && isOriginAllowed(origin, env)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function handleOptions(request: Request, env: Env): Response {
  const origin = request.headers.get("Origin");
  const headers: HeadersInit = {
    ...corsHeaders(origin, env),
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
  };
  return new Response(null, { status: 204, headers });
}

// ═══════════════════════════════════════════════════════════════════════════
// CRYPTO HELPERS
// ═══════════════════════════════════════════════════════════════════════════

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hashIP(
  ip: string | null,
  salt: string | undefined
): Promise<string | null> {
  if (!ip || !salt) return null;
  const encoder = new TextEncoder();
  // Delimiter prevents ambiguity (salt="abc", ip="def" vs salt="ab", ip="cdef")
  const data = encoder.encode(salt + ":" + ip);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(hashBuffer));
}

let warnedIdSecretUnset = false;

/**
 * Derive the stored/addressing id from the client's content-derived id.
 *
 * The client id is BLAKE3(canonical plaintext) — deterministic, which enables
 * dedup without decryption, but also means anyone who guesses the plaintext can
 * recompute it and confirm whether a submission exists (and the id is exposed
 * in the admin list). Passing it through a keyed HMAC yields a stored id that is
 * still deterministic (so dedup via the UNIQUE constraint is preserved) but
 * non-invertible without INTAKE_ID_SECRET — an attacker cannot compute it from a
 * guessed plaintext, defeating offline confirmation/enumeration.
 *
 * When INTAKE_ID_SECRET is unset, falls back to the client id verbatim (legacy,
 * unprotected) and warns once per isolate.
 */
async function deriveStoredId(
  clientId: string,
  secret: string | undefined
): Promise<string> {
  if (!secret) {
    if (!warnedIdSecretUnset) {
      warnedIdSecretUnset = true;
      console.warn(
        JSON.stringify({ event: "intake.config", code: "id_secret_unset" })
      );
    }
    return clientId;
  }
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(clientId));
  return bytesToHex(new Uint8Array(sig));
}

// ═══════════════════════════════════════════════════════════════════════════
// METADATA SANITIZATION
// ═══════════════════════════════════════════════════════════════════════════

/**
 * Strip query string (and fragment) from a Referer URL.
 * Prevents storing tokens, session IDs, or PII that may appear in URL params.
 */
function stripRefQuery(ref: string): string {
  try {
    const url = new URL(ref);
    return url.origin + url.pathname;
  } catch {
    // Not a valid URL — strip from ? or # onwards as fallback
    const cut = ref.search(/[?#]/);
    return cut >= 0 ? ref.slice(0, cut) : ref;
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// VALIDATION
// ═══════════════════════════════════════════════════════════════════════════

function getAllowedVersions(env: Env): Set<string> {
  if (!env.ALLOWED_VERSIONS) return new Set(DEFAULT_ALLOWED_VERSIONS);
  return new Set(
    env.ALLOWED_VERSIONS.split(",")
      .map((v) => v.trim())
      .filter(Boolean)
  );
}

function validateEnvelope(
  body: unknown,
  env: Env
): { ok: true; envelope: IntakeEnvelope } | { ok: false; error: string } {
  if (!body || typeof body !== "object") {
    return { ok: false, error: "Invalid request body" };
  }

  const obj = body as Record<string, unknown>;

  // Required fields
  if (typeof obj.v !== "string" || !obj.v) {
    return { ok: false, error: "Missing or invalid 'v' field" };
  }
  if (typeof obj.id !== "string" || !obj.id) {
    return { ok: false, error: "Missing or invalid 'id' field" };
  }
  if (obj.encrypted === undefined || obj.encrypted === null) {
    return { ok: false, error: "Missing 'encrypted' field" };
  }

  // Version check
  const allowedVersions = getAllowedVersions(env);
  if (!allowedVersions.has(obj.v)) {
    return { ok: false, error: "Unsupported version" };
  }

  // Normalize ID to lowercase before validation
  const normalizedId = obj.id.toLowerCase();

  // ID format check (64-char lowercase hex)
  if (!ID_HEX_REGEX.test(normalizedId)) {
    return { ok: false, error: "Invalid 'id' format" };
  }

  // Encrypted payload - accept string or object
  const encrypted = obj.encrypted;
  if (typeof encrypted !== "string" && typeof encrypted !== "object") {
    return { ok: false, error: "Invalid 'encrypted' field type" };
  }

  return {
    ok: true,
    envelope: {
      v: obj.v,
      id: normalizedId, // Store normalized lowercase
      encrypted,
      pqcUsed: obj.pqcUsed,
    },
  };
}

// ═══════════════════════════════════════════════════════════════════════════
// POST-QUANTUM ENFORCEMENT
// ═══════════════════════════════════════════════════════════════════════════

/**
 * Whether post-quantum encryption is required. Defaults to ON (fail closed);
 * only an explicit opt-out ("false"/"0"/"no"/"off") disables it, for
 * migration or development.
 */
function requirePqc(env: Env): boolean {
  const raw = (env.REQUIRE_PQC ?? "").trim().toLowerCase();
  if (raw === "") return REQUIRE_PQC_DEFAULT;
  return !(raw === "false" || raw === "0" || raw === "no" || raw === "off");
}

/**
 * Classify a submission as PQC or not — using the envelope's OWN declared
 * suite/version (authoritative), not just the client's `pqcUsed` flag
 * (spoofable). Reads metadata only; never decrypts. A submission counts as PQC
 * only if it is a v2 hybrid (AND-combined ML-KEM-1024 + X25519) AND the client
 * attests pqcUsed === true. Either signal missing => not PQC.
 */
function classifyEnvelope(
  encryptedJson: string,
  pqcUsedFlag: unknown
): { isPqc: boolean; v: string; suite: string } {
  let v = "";
  let suite = "";
  try {
    const inner = JSON.parse(encryptedJson) as Record<string, unknown>;
    v = typeof inner.v === "string" ? inner.v : "";
    suite = typeof inner.suite === "string" ? inner.suite : "";
  } catch {
    // Unparseable inner envelope => treat as non-PQC (fail closed).
  }
  const suiteIsPqc = v === PQC_ENVELOPE_VERSION && suite === PQC_SUITE;
  return { isPqc: suiteIsPqc && pqcUsedFlag === true, v, suite };
}

// ═══════════════════════════════════════════════════════════════════════════
// RATE LIMITING (fixed window, D1-backed, fail closed)
// ═══════════════════════════════════════════════════════════════════════════

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return bytesToHex(new Uint8Array(buf));
}

/**
 * Derive the rate-limit bucket key from the client IP + origin. The IP is
 * hashed (with INTAKE_IP_SALT when present) so no raw IP is stored. Returns
 * null when the client cannot be identified (no IP) — the caller fails closed.
 */
async function rateLimitBucket(
  clientIP: string | null,
  origin: string | null,
  salt: string | undefined
): Promise<string | null> {
  if (!clientIP) return null;
  const material = (salt ?? "intake-rl") + "|" + clientIP + "|" + (origin ?? "");
  return sha256Hex(material);
}

/**
 * Increment and check the fixed-window counter for a bucket, atomically.
 * Returns { allowed } on success, or { failed: true } if the store errored.
 */
async function checkRateLimit(
  env: Env,
  bucket: string,
  waitUntil: (p: Promise<unknown>) => void,
  nowMs: number
): Promise<{ allowed: boolean; failed?: boolean }> {
  const windowSec =
    parseInt(env.RATE_LIMIT_WINDOW_SEC || "", 10) || DEFAULT_RATE_LIMIT_WINDOW_SEC;
  const max = parseInt(env.RATE_LIMIT_MAX || "", 10) || DEFAULT_RATE_LIMIT_MAX;
  const windowStart = Math.floor(nowMs / 1000 / windowSec) * windowSec;

  try {
    // Atomic increment: a single statement returns the post-increment count.
    const row = await env.DB.prepare(
      `INSERT INTO intake_rate_limits (bucket, window_start, count)
       VALUES (?, ?, 1)
       ON CONFLICT(bucket, window_start) DO UPDATE SET count = count + 1
       RETURNING count`
    )
      .bind(bucket, windowStart)
      .first<{ count: number }>();

    const count = row ? Number(row.count) : 1;

    // Opportunistic, low-probability pruning of stale windows keeps the table
    // bounded without a scheduled job. Best-effort; never blocks the request.
    if (Math.random() < 0.02) {
      waitUntil(
        env.DB.prepare(`DELETE FROM intake_rate_limits WHERE window_start < ?`)
          .bind(windowStart - windowSec)
          .run()
          .catch(() => {})
      );
    }

    return { allowed: count <= max };
  } catch {
    return { allowed: false, failed: true };
  }
}

/**
 * Enforce rate limiting. Returns a 429 Response to short-circuit, or null to
 * proceed. Fails closed (deny) when the client can't be keyed or the store is
 * unavailable, unless RATE_LIMIT_FAIL_OPEN is set (dev). Logs only a sanitized
 * code + bucket prefix — never payload/ciphertext.
 */
async function enforceRateLimit(
  env: Env,
  request: Request,
  origin: string | null,
  waitUntil: (p: Promise<unknown>) => void
): Promise<Response | null> {
  if (flagEnabled(env.RATE_LIMIT_DISABLED)) return null;

  const clientIP = request.headers.get("CF-Connecting-IP");
  const bucket = await rateLimitBucket(clientIP, origin, env.INTAKE_IP_SALT);

  if (!bucket) {
    if (flagEnabled(env.RATE_LIMIT_FAIL_OPEN)) return null;
    console.warn(JSON.stringify({ event: "intake.ratelimit", code: "no_client_key" }));
    return errorResponse("Too many requests", 429, origin, env);
  }

  const result = await checkRateLimit(env, bucket, waitUntil, Date.now());

  if (result.failed) {
    if (flagEnabled(env.RATE_LIMIT_FAIL_OPEN)) return null;
    console.warn(
      JSON.stringify({
        event: "intake.ratelimit",
        code: "store_unavailable",
        bucketPrefix: bucket.slice(0, 12),
      })
    );
    return errorResponse("Too many requests", 429, origin, env);
  }

  if (!result.allowed) {
    console.warn(
      JSON.stringify({
        event: "intake.ratelimit",
        code: "rate_exceeded",
        bucketPrefix: bucket.slice(0, 12),
      })
    );
    return errorResponse("Too many requests", 429, origin, env);
  }

  return null;
}

// ═══════════════════════════════════════════════════════════════════════════
// RESPONSE HELPERS
// ═══════════════════════════════════════════════════════════════════════════

function jsonResponse(
  data: object,
  status: number,
  origin: string | null,
  env: Env
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...corsHeaders(origin, env),
    },
  });
}

function errorResponse(
  error: string,
  status: number,
  origin: string | null,
  env: Env
): Response {
  return jsonResponse({ ok: false, error }, status, origin, env);
}

// ═══════════════════════════════════════════════════════════════════════════
// NOTIFICATION (metadata only)
// ═══════════════════════════════════════════════════════════════════════════

async function notifyWebhook(
  url: string,
  payload: { id: string; v: string; received_at: string }
): Promise<void> {
  try {
    await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        text: `New intake submission: ${payload.id.slice(0, 12)}…`,
        embeds: [{
          title: "Secure Intake Submission",
          fields: [
            { name: "ID", value: payload.id },
            { name: "Version", value: payload.v },
            { name: "Received", value: payload.received_at },
          ],
        }],
        // Discord-compatible format
        content: `New intake submission \`${payload.id.slice(0, 12)}…\` (${payload.v}) at ${payload.received_at}`,
      }),
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    // Best-effort - never fail the intake on webhook error
  }
}

// ═══════════════════════════════════════════════════════════════════════════
// MAIN HANDLER
// ═══════════════════════════════════════════════════════════════════════════

export const onRequest: PagesFunction<Env> = async (context) => {
  const { request, env } = context;
  const origin = request.headers.get("Origin");

  // Handle CORS preflight
  if (request.method === "OPTIONS") {
    return handleOptions(request, env);
  }

  // Only allow POST
  if (request.method !== "POST") {
    return errorResponse("Method not allowed", 405, origin, env);
  }

  // Check content-type
  const contentType = request.headers.get("Content-Type") || "";
  if (!contentType.includes("application/json")) {
    return errorResponse("Content-Type must be application/json", 415, origin, env);
  }

  // Rate limiting — before body read / crypto work, so floods are cheap to
  // reject. Fails closed by default.
  const limited = await enforceRateLimit(env, request, origin, context.waitUntil.bind(context));
  if (limited) return limited;

  const maxBytes =
    parseInt(env.MAX_BODY_BYTES || "", 10) || DEFAULT_MAX_BODY_BYTES;

  // True byte-length enforcement via arrayBuffer
  // Do NOT trust Content-Length header alone
  let rawBytes: ArrayBuffer;
  try {
    rawBytes = await request.arrayBuffer();
  } catch {
    return errorResponse("Failed to read request body", 400, origin, env);
  }

  if (rawBytes.byteLength > maxBytes) {
    return errorResponse(
      `Request body too large (max ${maxBytes} bytes)`,
      413,
      origin,
      env
    );
  }

  // Parse body
  let body: unknown;
  try {
    const decoder = new TextDecoder();
    const text = decoder.decode(rawBytes);
    body = JSON.parse(text);
  } catch {
    return errorResponse("Invalid JSON", 400, origin, env);
  }

  // Validate envelope
  const validation = validateEnvelope(body, env);
  if (!validation.ok) {
    return errorResponse(validation.error, 400, origin, env);
  }

  const { envelope } = validation;

  // Serialize encrypted payload (for storage/size check).
  const encryptedJson =
    typeof envelope.encrypted === "string"
      ? envelope.encrypted
      : JSON.stringify(envelope.encrypted);

  // Enforce the encrypted-payload size cap before any further work.
  const encryptedBytes = new TextEncoder().encode(encryptedJson);
  if (encryptedBytes.byteLength > maxBytes) {
    return errorResponse("Encrypted payload too large", 413, origin, env);
  }

  // Derive the non-invertible stored/addressing id (keyed HMAC of the client's
  // content hash). Used for storage, dedup, responses, and logs — the raw
  // client id is never persisted or logged.
  const storedId = await deriveStoredId(envelope.id, env.INTAKE_ID_SECRET);

  // Post-quantum enforcement (fail closed by default). Reject classical-only
  // or legacy envelopes so a downgrade cannot be silently persisted. Logs only
  // a sanitized code + envelope metadata (never payload/ciphertext).
  if (requirePqc(env)) {
    const cls = classifyEnvelope(encryptedJson, envelope.pqcUsed);
    if (!cls.isPqc) {
      console.warn(
        JSON.stringify({
          event: "intake.rejected",
          code: "pqc_required",
          envelopeVersion: cls.v || "unknown",
          suite: cls.suite || "unknown",
          idPrefix: storedId.slice(0, 12),
        })
      );
      return errorResponse("Post-quantum encryption required", 422, origin, env);
    }
  }

  // Hash client IP
  const clientIP = request.headers.get("CF-Connecting-IP");
  const ipHash = await hashIP(clientIP, env.INTAKE_IP_SALT);

  // Optional metadata (clamped to prevent abuse)
  const ua = request.headers.get("User-Agent")?.slice(0, MAX_UA_BYTES) || null;

  // Strip query string from Referer before storing — prevents accidental
  // persistence of tokens, session IDs, or PII in URL parameters.
  const rawRef = request.headers.get("Referer");
  const ref = rawRef ? stripRefQuery(rawRef).slice(0, MAX_REF_BYTES) : null;

  // Insert to D1
  try {
    await env.DB.prepare(
      `INSERT INTO intake_requests (id, v, encrypted_json, ip_hash, ua, ref)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(storedId, envelope.v, encryptedJson, ipHash, ua, ref)
      .run();

    // Best-effort notification (metadata only - no plaintext)
    if (env.NOTIFY_WEBHOOK_URL) {
      const receivedAt = new Date().toISOString();
      context.waitUntil(
        notifyWebhook(env.NOTIFY_WEBHOOK_URL, {
          id: storedId,
          v: envelope.v,
          received_at: receivedAt,
        })
      );
    }

    return jsonResponse(
      { ok: true, id: storedId, status: "created" },
      201,
      origin,
      env
    );
  } catch (err: unknown) {
    // Check for unique constraint violation (duplicate ID)
    const message = err instanceof Error ? err.message : "";
    if (
      message.includes("UNIQUE constraint failed") ||
      message.includes("SQLITE_CONSTRAINT")
    ) {
      return jsonResponse(
        { ok: true, id: storedId, status: "duplicate" },
        200,
        origin,
        env
      );
    }

    // Generic error - do not leak internals
    return errorResponse("Database error", 500, origin, env);
  }
};
