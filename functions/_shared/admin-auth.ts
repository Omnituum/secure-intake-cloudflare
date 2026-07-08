/**
 * Admin authentication and response utilities.
 *
 * The identity is established by cryptographically verifying the Cloudflare
 * Access assertion JWT (see access-jwt.ts) — NOT by trusting the plaintext
 * `Cf-Access-Authenticated-User-Email` header, which is spoofable on any route
 * that can be reached without transiting the Access policy.
 */

import { verifyAccessJwt, type AccessConfig } from "./access-jwt";

export interface AdminEnv {
  DB: D1Database;
  ADMIN_EMAILS?: string;
  ADMIN_UI_ORIGIN?: string; // e.g. "https://admin.omnituum.com"
  // Cloudflare Access JWT verification (required — fail closed if unset):
  ACCESS_AUD?: string; // Access application Audience (AUD) tag
  ACCESS_TEAM_DOMAIN?: string; // e.g. "myteam" or "myteam.cloudflareaccess.com"
  ACCESS_JWKS_URL?: string; // optional explicit JWKS URL (overrides team domain)
}

type AuthResult =
  | { ok: true; email: string }
  | { ok: false; response: Response };

const NO_STORE_HEADERS = {
  "Cache-Control": "no-store",
  "Content-Type": "application/json",
} as const;

/**
 * Verify the request carries a valid Cloudflare Access assertion and that the
 * authenticated user is in the ADMIN_EMAILS allowlist.
 *
 * Fails closed: if Access verification is not configured, or the assertion is
 * missing/invalid, the request is rejected. The verified email comes from the
 * signed JWT claims, never from the raw email header.
 */
export async function verifyAdmin(
  request: Request,
  env: AdminEnv
): Promise<AuthResult> {
  const config: AccessConfig = {
    aud: env.ACCESS_AUD || "",
    teamDomain: env.ACCESS_TEAM_DOMAIN,
    jwksUrl: env.ACCESS_JWKS_URL,
  };

  const verified = await verifyAccessJwt(request, config);
  if (!verified.ok) {
    // 500 = server misconfiguration (Access not set up); 401/403/503 otherwise.
    // Never leak the specific reason to the client.
    const status = verified.status === 500 ? 500 : verified.status;
    const error = status === 500 ? "server_misconfigured" : "unauthorized";
    return { ok: false, response: adminJson({ ok: false, error }, status) };
  }

  const email = verified.email;

  // If ADMIN_EMAILS is set, enforce allowlist against the verified email.
  if (env.ADMIN_EMAILS) {
    const allowed = new Set(
      env.ADMIN_EMAILS.split(",").map((e) => e.trim().toLowerCase()).filter(Boolean)
    );
    if (!allowed.has(email.toLowerCase())) {
      return {
        ok: false,
        response: adminJson({ ok: false, error: "unauthorized" }, 403),
      };
    }
  }

  return { ok: true, email };
}

/**
 * JSON response with Cache-Control: no-store.
 */
export function adminJson(data: object, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: NO_STORE_HEADERS,
  });
}

/**
 * Return CORS headers for admin API responses.
 * Only reflects the configured ADMIN_UI_ORIGIN — never wildcards.
 */
export function adminCorsHeaders(
  request: Request,
  env: AdminEnv
): Record<string, string> {
  const origin = request.headers.get("Origin");
  const headers: Record<string, string> = { Vary: "Origin" };

  if (origin && env.ADMIN_UI_ORIGIN && origin === env.ADMIN_UI_ORIGIN) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Access-Control-Allow-Credentials"] = "true";
  }

  return headers;
}

/**
 * Handle CORS preflight (OPTIONS) for admin API routes.
 * Preflight does not carry cookies, so no auth check needed.
 */
export function adminPreflight(
  request: Request,
  env: AdminEnv
): Response {
  return new Response(null, {
    status: 204,
    headers: {
      ...adminCorsHeaders(request, env),
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Max-Age": "86400",
    },
  });
}

/**
 * Log an admin event to the audit trail.
 */
export async function logEvent(
  db: D1Database,
  intakeId: string,
  event: string,
  actor: string,
  meta?: Record<string, unknown>
): Promise<void> {
  try {
    await db.prepare(
      `INSERT INTO intake_events (intake_id, event, actor, meta) VALUES (?, ?, ?, ?)`
    ).bind(
      intakeId,
      event,
      actor,
      meta ? JSON.stringify(meta) : null
    ).run();
  } catch {
    // Best-effort audit logging - do not fail the request
  }
}
