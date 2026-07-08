/**
 * Stored-id derivation tests for POST /api/intake.
 *
 * The stored/addressing id is a keyed HMAC of the client's content-derived id,
 * so it is deterministic (dedup preserved) but non-invertible without the
 * server secret (offline confirmation/enumeration blocked). Without the secret
 * it falls back to the client id verbatim (legacy).
 *
 * Usage: npx tsx test/stored-id.test.ts
 */

import { createHmac } from "node:crypto";
import { onRequest } from "../functions/api/intake.js";

let passed = 0;
let failed = 0;
function assert(cond: boolean, msg: string): void {
  if (cond) { console.log(`✓ ${msg}`); passed++; }
  else { console.error(`✘ ${msg}`); failed++; }
}

function mockDB() {
  return {
    prepare() { return { bind() { return { async run() { return { meta: { changes: 1 } }; } }; } }; },
  } as unknown as D1Database;
}

const CLIENT_ID = "b".repeat(64); // stand-in for BLAKE3(canonical plaintext)

function v2Body() {
  return {
    v: "loggie.intake.v1",
    id: CLIENT_ID,
    pqcUsed: true,
    encrypted: JSON.stringify({
      v: "omnituum.hybrid.v2", suite: "x25519+mlkem1024", aead: "xsalsa20poly1305",
      x25519Epk: "00".repeat(32), kyberKemCt: "AA==",
      ckWrap: { nonce: "AA==", wrapped: "AA==" },
      contentNonce: "AA==", ciphertext: "AA==", meta: { createdAt: "2026-07-07T00:00:00Z" },
    }),
  };
}

async function submit(env: Record<string, unknown>): Promise<{ status: number; id?: string }> {
  const request = new Request("https://intake.example.com/api/intake", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(v2Body()),
  });
  // Rate limiting disabled here — these tests isolate stored-id derivation.
  const ctx = { request, env: { DB: mockDB(), RATE_LIMIT_DISABLED: "true", ...env }, waitUntil: () => {}, data: {} } as any;
  const resp: Response = await onRequest(ctx);
  const json: any = await resp.json().catch(() => ({}));
  return { status: resp.status, id: json.id };
}

async function main() {
  console.log("Stored-id derivation tests");
  console.log("==========================");

  const SECRET = "server-id-secret-value";
  const expectedHmac = createHmac("sha256", SECRET).update(CLIENT_ID).digest("hex");

  // 1. With secret: stored id is the HMAC, not the raw client id
  {
    const r = await submit({ INTAKE_ID_SECRET: SECRET });
    assert(r.status === 201, "v2 submission accepted");
    assert(r.id === expectedHmac, "stored id = HMAC-SHA256(secret, clientId)");
    assert(r.id !== CLIENT_ID, "stored id is NOT the raw client content hash");
    assert(/^[a-f0-9]{64}$/.test(r.id || ""), "stored id is 64-char hex (addressable like before)");
  }

  // 2. Deterministic: same submission → same stored id (dedup preserved)
  {
    const a = await submit({ INTAKE_ID_SECRET: SECRET });
    const b = await submit({ INTAKE_ID_SECRET: SECRET });
    assert(a.id === b.id, "same plaintext → same stored id (dedup deterministic)");
  }

  // 3. Different secret → different stored id (non-invertible without THE secret)
  {
    const r = await submit({ INTAKE_ID_SECRET: "a-different-secret" });
    assert(r.id !== expectedHmac && r.id !== CLIENT_ID, "different secret yields a different stored id");
  }

  // 4. No secret → legacy passthrough (backward compatible)
  {
    const r = await submit({});
    assert(r.id === CLIENT_ID, "without secret, stored id falls back to client id (legacy)");
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.error("\n✘ TESTS FAILED\n"); process.exit(1); }
  console.log("\n✅ All stored-id tests passed\n");
}

main();
