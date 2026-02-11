#!/usr/bin/env node
/**
 * Smoke test for /api/intake endpoint
 *
 * Usage: node scripts/smoke-post.mjs [endpoint]
 *
 * Default endpoint: http://localhost:8788
 */

const DEFAULT_ENDPOINT = "http://localhost:8788";

// ═══════════════════════════════════════════════════════════════════════════
// TEST DATA
// ═══════════════════════════════════════════════════════════════════════════

// Generate a unique ID for each test run
function generateTestId() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function createTestEnvelope(id) {
  return {
    v: "loggie.intake.v1",
    id,
    encrypted: JSON.stringify({
      // Simulated encrypted payload (would be real ciphertext in production)
      x25519Ciphertext: "dGVzdC1jaXBoZXJ0ZXh0",
      kyberCiphertext: "dGVzdC1reWJlci1jaXBoZXJ0ZXh0",
      nonce: "dGVzdC1ub25jZQ==",
      ciphertext: "dGVzdC1lbmNyeXB0ZWQtcGF5bG9hZA==",
    }),
  };
}

// ═══════════════════════════════════════════════════════════════════════════
// TEST RUNNER
// ═══════════════════════════════════════════════════════════════════════════

async function post(endpoint, body, options = {}) {
  const url = `${endpoint}/api/intake`;
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Origin": options.origin || "http://localhost:3000",
      ...options.headers,
    },
    body: JSON.stringify(body),
  });

  const data = await response.json().catch(() => null);
  return { status: response.status, data, headers: response.headers };
}

async function runTests(endpoint) {
  console.log(`\n═══════════════════════════════════════════════════════════════`);
  console.log(`  Smoke Test: ${endpoint}/api/intake`);
  console.log(`═══════════════════════════════════════════════════════════════\n`);

  let passed = 0;
  let failed = 0;

  function test(name, condition, details = "") {
    if (condition) {
      console.log(`✓ ${name}`);
      passed++;
    } else {
      console.log(`✗ ${name}${details ? ` - ${details}` : ""}`);
      failed++;
    }
  }

  // Test 1: Valid submission -> 201 created
  const testId = generateTestId();
  const envelope = createTestEnvelope(testId);

  console.log(`Test ID: ${testId.slice(0, 16)}...\n`);

  const res1 = await post(endpoint, envelope);
  test(
    "POST valid envelope -> 201 created",
    res1.status === 201 && res1.data?.ok === true && res1.data?.status === "created",
    `status=${res1.status}, data=${JSON.stringify(res1.data)}`
  );

  // Test 2: Duplicate submission -> 200 duplicate
  const res2 = await post(endpoint, envelope);
  test(
    "POST duplicate envelope -> 200 duplicate",
    res2.status === 200 && res2.data?.ok === true && res2.data?.status === "duplicate",
    `status=${res2.status}, data=${JSON.stringify(res2.data)}`
  );

  // Test 3: CORS header present
  test(
    "Response includes Access-Control-Allow-Origin",
    res1.headers.has("Access-Control-Allow-Origin") || res1.headers.has("access-control-allow-origin"),
    `headers=${[...res1.headers.entries()].map(([k, v]) => `${k}: ${v}`).join(", ")}`
  );

  // Test 4: Missing required field -> 400
  const res3 = await post(endpoint, { v: "loggie.intake.v1", id: testId });
  test(
    "POST missing 'encrypted' -> 400",
    res3.status === 400 && res3.data?.ok === false,
    `status=${res3.status}, data=${JSON.stringify(res3.data)}`
  );

  // Test 5: Invalid version -> 400
  const res4 = await post(endpoint, { ...envelope, v: "invalid.v9", id: generateTestId() });
  test(
    "POST invalid version -> 400",
    res4.status === 400 && res4.data?.ok === false,
    `status=${res4.status}, data=${JSON.stringify(res4.data)}`
  );

  // Test 6: Invalid ID format -> 400
  const res5 = await post(endpoint, { ...envelope, id: "not-a-valid-hex-id" });
  test(
    "POST invalid ID format -> 400",
    res5.status === 400 && res5.data?.ok === false,
    `status=${res5.status}, data=${JSON.stringify(res5.data)}`
  );

  // Test 7: Uppercase ID normalized to lowercase -> 200 duplicate (same as lowercase)
  const uppercaseId = testId.toUpperCase();
  const uppercaseEnvelope = createTestEnvelope(uppercaseId);
  const res6 = await post(endpoint, uppercaseEnvelope);
  test(
    "POST uppercase ID -> normalized, returns duplicate",
    res6.status === 200 && res6.data?.status === "duplicate",
    `status=${res6.status}, data=${JSON.stringify(res6.data)}`
  );

  // Test 7: OPTIONS preflight
  const preflightRes = await fetch(`${endpoint}/api/intake`, {
    method: "OPTIONS",
    headers: {
      "Origin": "http://localhost:3000",
      "Access-Control-Request-Method": "POST",
    },
  });
  test(
    "OPTIONS preflight -> 204",
    preflightRes.status === 204,
    `status=${preflightRes.status}`
  );

  // Summary
  console.log(`\n═══════════════════════════════════════════════════════════════`);
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log(`═══════════════════════════════════════════════════════════════\n`);

  return failed === 0;
}

// ═══════════════════════════════════════════════════════════════════════════
// MAIN
// ═══════════════════════════════════════════════════════════════════════════

const endpoint = process.argv[2] || DEFAULT_ENDPOINT;

runTests(endpoint)
  .then((success) => {
    process.exit(success ? 0 : 1);
  })
  .catch((err) => {
    console.error("Smoke test error:", err);
    process.exit(1);
  });
