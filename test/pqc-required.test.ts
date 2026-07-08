/**
 * PQC enforcement tests for POST /api/intake.
 *
 * Fail-closed policy: only v2 hybrid (ML-KEM-1024 + X25519) envelopes are
 * accepted when REQUIRE_PQC is on (the default). Classical-only / legacy
 * envelopes are rejected. The envelope's own declared suite/version is
 * authoritative — the client's `pqcUsed` flag alone cannot force acceptance.
 *
 * Usage: npx tsx test/pqc-required.test.ts
 */

import { onRequest } from "../functions/api/intake.js";

let passed = 0;
let failed = 0;
function assert(cond: boolean, msg: string): void {
  if (cond) { console.log(`✓ ${msg}`); passed++; }
  else { console.error(`✘ ${msg}`); failed++; }
}

// ── Mocks ────────────────────────────────────────────────────────────────────

function mockDB() {
  return {
    prepare() {
      return {
        bind() {
          return { async run() { return { meta: { changes: 1 } }; } };
        },
      };
    },
  } as unknown as D1Database;
}

const VALID_ID = "a".repeat(64);

function envelope(v: string, suite: string): string {
  return JSON.stringify({
    v, suite, aead: "xsalsa20poly1305",
    x25519Epk: "00".repeat(32),
    kyberKemCt: v === "omnituum.hybrid.v2" ? "AA==" : "",
    ...(v === "omnituum.hybrid.v2"
      ? { ckWrap: { nonce: "AA==", wrapped: "AA==" } }
      : { x25519Wrap: { nonce: "AA==", wrapped: "AA==" }, kyberWrap: { nonce: "", wrapped: "" } }),
    contentNonce: "AA==", ciphertext: "AA==", meta: { createdAt: "2026-07-07T00:00:00Z" },
  });
}

async function submit(
  env: Record<string, unknown>,
  body: Record<string, unknown>
): Promise<{ status: number; json: any }> {
  const request = new Request("https://intake.example.com/api/intake", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const ctx = {
    request,
    // Rate limiting disabled here — these tests isolate the PQC gate.
    env: { DB: mockDB(), RATE_LIMIT_DISABLED: "true", ...env },
    waitUntil: (_p: Promise<unknown>) => {},
    data: {},
  } as any;
  const resp: Response = await onRequest(ctx);
  return { status: resp.status, json: await resp.json().catch(() => ({})) };
}

const V2_BODY = { v: "loggie.intake.v1", id: VALID_ID, pqcUsed: true, encrypted: envelope("omnituum.hybrid.v2", "x25519+mlkem1024") };
const V1_CLASSICAL_BODY = { v: "loggie.intake.v1", id: VALID_ID, pqcUsed: false, encrypted: envelope("omnituum.hybrid.v1", "x25519") };

// ── Tests ────────────────────────────────────────────────────────────────────

async function main() {
  console.log("PQC enforcement tests");
  console.log("=====================");

  // 1. v2 hybrid accepted (REQUIRE_PQC defaults ON)
  {
    const r = await submit({}, V2_BODY);
    assert(r.status === 201 && r.json.status === "created", "v2 hybrid accepted (default REQUIRE_PQC on)");
  }

  // 2. v1 classical-only rejected when REQUIRE_PQC on (default)
  {
    const r = await submit({}, V1_CLASSICAL_BODY);
    assert(r.status === 422 && r.json.ok === false, "v1 classical-only rejected (default on)");
    assert(!JSON.stringify(r.json).toLowerCase().includes("ciphertext"), "rejection error leaks no payload detail");
  }

  // 3. legacy/classical accepted ONLY when explicitly disabled
  {
    const r = await submit({ REQUIRE_PQC: "false" }, V1_CLASSICAL_BODY);
    assert(r.status === 201 && r.json.status === "created", 'v1 classical accepted when REQUIRE_PQC="false"');
  }

  // 4. suite is authoritative: spoofed pqcUsed:true on a classical envelope is rejected
  {
    const spoof = { ...V1_CLASSICAL_BODY, pqcUsed: true };
    const r = await submit({}, spoof);
    assert(r.status === 422, "spoofed pqcUsed:true on classical envelope still rejected (suite authoritative)");
  }

  // 5. attestation required: v2 suite but pqcUsed:false is rejected
  {
    const noAttest = { ...V2_BODY, pqcUsed: false };
    const r = await submit({}, noAttest);
    assert(r.status === 422, "v2 suite without pqcUsed:true rejected (both signals required)");
  }

  // 6. explicit opt-out still accepts v2 (no regression)
  {
    const r = await submit({ REQUIRE_PQC: "false" }, V2_BODY);
    assert(r.status === 201, "v2 still accepted when REQUIRE_PQC disabled");
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.error("\n✘ TESTS FAILED\n"); process.exit(1); }
  console.log("\n✅ All PQC enforcement tests passed\n");
}

main();
