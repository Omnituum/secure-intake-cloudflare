/**
 * Cloudflare Access JWT verification.
 *
 * The `Cf-Access-Authenticated-User-Email` header is trustworthy ONLY if the
 * request provably transited a Cloudflare Access policy. That proof is the
 * signed `Cf-Access-Jwt-Assertion` token — NOT the email header, which any
 * caller can set if the route is reachable without Access (e.g. hitting a
 * *.pages.dev origin that sits outside the Access application).
 *
 * This module verifies the assertion JWT (RS256) against the team's published
 * JWKS, and checks issuer, audience (the Access application AUD tag), and
 * expiry. Callers must use the email from the VERIFIED claims, not the header.
 *
 * No external dependencies — verification uses WebCrypto (crypto.subtle),
 * available in the Cloudflare Workers/Pages runtime.
 */

export interface AccessConfig {
  /** Access application AUD tag (hex). From the Access app's "Application Audience". */
  aud: string;
  /**
   * Team domain, e.g. "myteam" or "myteam.cloudflareaccess.com".
   * Used to derive the issuer and the JWKS URL.
   */
  teamDomain?: string;
  /** Explicit JWKS URL. Overrides teamDomain derivation if set. */
  jwksUrl?: string;
}

export type AccessResult =
  | { ok: true; email: string; claims: JwtClaims }
  | { ok: false; reason: string; status: number };

interface JwtClaims {
  aud?: string | string[];
  email?: string;
  iss?: string;
  exp?: number;
  iat?: number;
  nbf?: number;
  [k: string]: unknown;
}

interface Jwk {
  kid: string;
  kty: string;
  n: string;
  e: string;
  alg?: string;
  use?: string;
}

// ─────────────────────────────────────────────────────────────────────────────
// JWKS cache (per-isolate). Cloudflare Access rotates keys; cache briefly.
// ─────────────────────────────────────────────────────────────────────────────

const JWKS_TTL_MS = 60 * 60 * 1000; // 1 hour
const jwksCache = new Map<string, { fetchedAt: number; keys: Map<string, CryptoKey> }>();

function normalizeTeamHost(teamDomain: string): string {
  const d = teamDomain.trim().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  return d.includes(".") ? d : `${d}.cloudflareaccess.com`;
}

function resolveEndpoints(config: AccessConfig): { issuer: string; jwksUrl: string } | null {
  if (config.jwksUrl) {
    // Derive issuer from the JWKS origin.
    try {
      const u = new URL(config.jwksUrl);
      return { issuer: u.origin, jwksUrl: config.jwksUrl };
    } catch {
      return null;
    }
  }
  if (config.teamDomain) {
    const host = normalizeTeamHost(config.teamDomain);
    return {
      issuer: `https://${host}`,
      jwksUrl: `https://${host}/cdn-cgi/access/certs`,
    };
  }
  return null;
}

async function getVerificationKeys(jwksUrl: string): Promise<Map<string, CryptoKey>> {
  const cached = jwksCache.get(jwksUrl);
  if (cached && Date.now() - cached.fetchedAt < JWKS_TTL_MS) {
    return cached.keys;
  }

  const resp = await fetch(jwksUrl, { signal: AbortSignal.timeout(5000) });
  if (!resp.ok) {
    throw new Error(`JWKS fetch failed: ${resp.status}`);
  }
  const body = (await resp.json()) as { keys?: Jwk[] };
  const keys = new Map<string, CryptoKey>();
  for (const jwk of body.keys || []) {
    if (jwk.kty !== "RSA" || !jwk.kid) continue;
    try {
      const key = await crypto.subtle.importKey(
        "jwk",
        { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"]
      );
      keys.set(jwk.kid, key);
    } catch {
      // Skip malformed key
    }
  }
  jwksCache.set(jwksUrl, { fetchedAt: Date.now(), keys });
  return keys;
}

// ─────────────────────────────────────────────────────────────────────────────
// base64url helpers
// ─────────────────────────────────────────────────────────────────────────────

function b64urlToBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlToString(s: string): string {
  return new TextDecoder().decode(b64urlToBytes(s));
}

// ─────────────────────────────────────────────────────────────────────────────
// Verification
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Verify a Cloudflare Access assertion token.
 * Returns the verified email on success. Fails closed on any error.
 */
export async function verifyAccessJwt(
  request: Request,
  config: AccessConfig
): Promise<AccessResult> {
  const endpoints = resolveEndpoints(config);
  if (!config.aud || !endpoints) {
    // Fail closed: without verification config we cannot trust the identity
    // header, so we must NOT fall back to trusting it.
    return {
      ok: false,
      reason: "access_not_configured",
      status: 500,
    };
  }

  const token = request.headers.get("cf-access-jwt-assertion");
  if (!token) {
    return { ok: false, reason: "missing_assertion", status: 401 };
  }

  const parts = token.split(".");
  if (parts.length !== 3) {
    return { ok: false, reason: "malformed_token", status: 401 };
  }
  const [headerB64, payloadB64, sigB64] = parts;

  let header: { alg?: string; kid?: string };
  let claims: JwtClaims;
  try {
    header = JSON.parse(b64urlToString(headerB64));
    claims = JSON.parse(b64urlToString(payloadB64));
  } catch {
    return { ok: false, reason: "malformed_token", status: 401 };
  }

  if (header.alg !== "RS256" || !header.kid) {
    return { ok: false, reason: "unsupported_alg", status: 401 };
  }

  let keys: Map<string, CryptoKey>;
  try {
    keys = await getVerificationKeys(endpoints.jwksUrl);
  } catch {
    return { ok: false, reason: "jwks_unavailable", status: 503 };
  }

  const key = keys.get(header.kid);
  if (!key) {
    return { ok: false, reason: "unknown_kid", status: 401 };
  }

  const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  const signature = b64urlToBytes(sigB64);
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    signature,
    signingInput
  );
  if (!valid) {
    return { ok: false, reason: "bad_signature", status: 401 };
  }

  // Claim checks (only after the signature is proven).
  const now = Math.floor(Date.now() / 1000);
  const skew = 60; // seconds
  if (typeof claims.exp === "number" && now > claims.exp + skew) {
    return { ok: false, reason: "expired", status: 401 };
  }
  if (typeof claims.nbf === "number" && now + skew < claims.nbf) {
    return { ok: false, reason: "not_yet_valid", status: 401 };
  }
  if (claims.iss !== endpoints.issuer) {
    return { ok: false, reason: "bad_issuer", status: 401 };
  }
  const auds = Array.isArray(claims.aud) ? claims.aud : claims.aud ? [claims.aud] : [];
  if (!auds.includes(config.aud)) {
    return { ok: false, reason: "bad_audience", status: 401 };
  }
  if (!claims.email || typeof claims.email !== "string") {
    return { ok: false, reason: "no_email_claim", status: 401 };
  }

  return { ok: true, email: claims.email, claims };
}
