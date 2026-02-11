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
}

interface IntakeEnvelope {
  v: string;
  id: string;
  encrypted: string | object;
}

// ═══════════════════════════════════════════════════════════════════════════
// CONSTANTS
// ═══════════════════════════════════════════════════════════════════════════

const DEFAULT_MAX_BODY_BYTES = 65536; // 64KB
const DEFAULT_ALLOWED_VERSIONS = ["loggie.intake.v1"];
const ID_HEX_REGEX = /^[a-f0-9]{64}$/i; // 64-char hex (BLAKE3)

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
  return allowed.has(origin) || allowed.has("*");
}

function corsHeaders(origin: string | null, env: Env): HeadersInit {
  const headers: HeadersInit = {
    "Vary": "Origin",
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
// IP HASHING
// ═══════════════════════════════════════════════════════════════════════════

async function hashIP(ip: string | null, salt: string | undefined): Promise<string | null> {
  if (!ip || !salt) return null;
  const encoder = new TextEncoder();
  const data = encoder.encode(salt + ip);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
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
    return { ok: false, error: `Unsupported version '${obj.v}'` };
  }

  // ID format check (64-char hex)
  if (!ID_HEX_REGEX.test(obj.id)) {
    return { ok: false, error: "Invalid 'id' format (expected 64-char hex)" };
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
      id: obj.id,
      encrypted,
    },
  };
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

  // Check body size
  const maxBytes = parseInt(env.MAX_BODY_BYTES || "", 10) || DEFAULT_MAX_BODY_BYTES;
  const contentLength = parseInt(request.headers.get("Content-Length") || "0", 10);
  if (contentLength > maxBytes) {
    return errorResponse(`Request body too large (max ${maxBytes} bytes)`, 413, origin, env);
  }

  // Parse body
  let body: unknown;
  try {
    const text = await request.text();
    if (text.length > maxBytes) {
      return errorResponse(`Request body too large (max ${maxBytes} bytes)`, 413, origin, env);
    }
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

  // Serialize encrypted payload
  const encryptedJson =
    typeof envelope.encrypted === "string"
      ? envelope.encrypted
      : JSON.stringify(envelope.encrypted);

  // Check encrypted payload size
  if (encryptedJson.length > maxBytes) {
    return errorResponse("Encrypted payload too large", 413, origin, env);
  }

  // Hash client IP
  const clientIP = request.headers.get("CF-Connecting-IP");
  const ipHash = await hashIP(clientIP, env.INTAKE_IP_SALT);

  // Optional metadata
  const ua = request.headers.get("User-Agent")?.slice(0, 512) || null;
  const ref = request.headers.get("Referer")?.slice(0, 512) || null;

  // Insert to D1
  try {
    await env.DB.prepare(
      `INSERT INTO intake_requests (id, v, encrypted_json, ip_hash, ua, ref)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(envelope.id, envelope.v, encryptedJson, ipHash, ua, ref)
      .run();

    return jsonResponse(
      { ok: true, id: envelope.id, status: "created" },
      201,
      origin,
      env
    );
  } catch (err: unknown) {
    // Check for unique constraint violation (duplicate ID)
    const message = err instanceof Error ? err.message : String(err);
    if (message.includes("UNIQUE constraint failed") || message.includes("SQLITE_CONSTRAINT")) {
      return jsonResponse(
        { ok: true, id: envelope.id, status: "duplicate" },
        200,
        origin,
        env
      );
    }

    // Log error for debugging (no sensitive data)
    console.error("D1 insert error:", message);
    return errorResponse("Database error", 500, origin, env);
  }
};
