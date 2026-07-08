/**
 * Rate-limiting tests for POST /api/intake.
 *
 * Covers: normal allowed flow, burst rejection, window reset, per-key
 * isolation, fail-closed on store error, and that rejection logs carry no
 * payload/ciphertext.
 *
 * Usage: npx tsx test/rate-limit.test.ts
 */

import { onRequest } from "../functions/api/intake.js";

let passed = 0;
let failed = 0;
function assert(cond: boolean, msg: string): void {
  if (cond) { console.log(`✓ ${msg}`); passed++; }
  else { console.error(`✘ ${msg}`); failed++; }
}

// Stateful mock D1: real fixed-window counter for the RETURNING statement.
function makeDB(opts: { throwOnRateLimit?: boolean } = {}) {
  const counters = new Map<string, number>();
  return {
    prepare(sql: string) {
      return {
        bind(...args: unknown[]) {
          return {
            async first<T>() {
              if (sql.includes("intake_rate_limits") && sql.includes("RETURNING count")) {
                if (opts.throwOnRateLimit) throw new Error("store down");
                const key = `${args[0]}|${args[1]}`;
                const c = (counters.get(key) || 0) + 1;
                counters.set(key, c);
                return { count: c } as unknown as T;
              }
              return null as unknown as T;
            },
            async run() { return { meta: { changes: 1 } }; },
          };
        },
      };
    },
  } as unknown as D1Database;
}

const CIPHERTEXT_MARKER = "CIPHERTEXT_SECRET_MARKER_DO_NOT_LOG";

function v2Body() {
  return {
    v: "loggie.intake.v1",
    id: "c".repeat(64),
    pqcUsed: true,
    encrypted: JSON.stringify({
      v: "omnituum.hybrid.v2", suite: "x25519+mlkem1024", aead: "xsalsa20poly1305",
      x25519Epk: "00".repeat(32), kyberKemCt: "AA==",
      ckWrap: { nonce: "AA==", wrapped: "AA==" },
      contentNonce: "AA==", ciphertext: CIPHERTEXT_MARKER, meta: { createdAt: "2026-07-07T00:00:00Z" },
    }),
  };
}

async function submit(
  db: D1Database,
  env: Record<string, unknown>,
  ip: string
): Promise<number> {
  const request = new Request("https://intake.example.com/api/intake", {
    method: "POST",
    headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip },
    body: JSON.stringify(v2Body()),
  });
  const ctx = {
    request,
    env: { DB: db, INTAKE_IP_SALT: "rl-test-salt", ...env },
    waitUntil: (p: Promise<unknown>) => { if (p && (p as any).catch) (p as any).catch(() => {}); },
    data: {},
  } as any;
  const resp: Response = await onRequest(ctx);
  return resp.status;
}

async function main() {
  console.log("Rate-limiting tests");
  console.log("===================");

  const realNow = Date.now;
  const realRandom = Math.random;
  Math.random = () => 0.99; // disable probabilistic prune for determinism

  try {
    // 1. Normal allowed flow (limit 10, single request)
    {
      const s = await submit(makeDB(), { RATE_LIMIT_MAX: "10" }, "1.1.1.1");
      assert(s === 201, "normal request allowed (201)");
    }

    // 2. Burst rejection (limit 2 → 3rd rejected)
    {
      const db = makeDB();
      Date.now = () => 1_000_000_000_000; // fixed window
      const a = await submit(db, { RATE_LIMIT_MAX: "2", RATE_LIMIT_WINDOW_SEC: "60" }, "2.2.2.2");
      const b = await submit(db, { RATE_LIMIT_MAX: "2", RATE_LIMIT_WINDOW_SEC: "60" }, "2.2.2.2");
      const c = await submit(db, { RATE_LIMIT_MAX: "2", RATE_LIMIT_WINDOW_SEC: "60" }, "2.2.2.2");
      assert(a === 201 && b === 201, "first 2 within window allowed");
      assert(c === 429, "3rd within window rejected (429)");
    }

    // 3. Window reset (advance time past window → allowed again)
    {
      const db = makeDB();
      const env = { RATE_LIMIT_MAX: "1", RATE_LIMIT_WINDOW_SEC: "60" };
      Date.now = () => 1_000_000_000_000;
      const a = await submit(db, env, "3.3.3.3");
      const b = await submit(db, env, "3.3.3.3");
      Date.now = () => 1_000_000_000_000 + 61_000; // next window
      const c = await submit(db, env, "3.3.3.3");
      assert(a === 201 && b === 429, "limit 1: first allowed, second rejected");
      assert(c === 201, "after window reset, allowed again");
    }

    // 4. Per-key isolation (one IP's burst does not block another)
    {
      const db = makeDB();
      Date.now = () => 1_000_000_000_000;
      const env = { RATE_LIMIT_MAX: "1", RATE_LIMIT_WINDOW_SEC: "60" };
      await submit(db, env, "4.4.4.4");
      const blockedA = await submit(db, env, "4.4.4.4");
      const otherB = await submit(db, env, "5.5.5.5");
      assert(blockedA === 429 && otherB === 201, "separate IP has its own bucket");
    }

    // 5. Fail closed on store error; fail open only when configured
    {
      Date.now = () => 1_000_000_000_000;
      const denied = await submit(makeDB({ throwOnRateLimit: true }), { RATE_LIMIT_MAX: "10" }, "6.6.6.6");
      assert(denied === 429, "store error fails closed (429)");
      const allowed = await submit(makeDB({ throwOnRateLimit: true }), { RATE_LIMIT_MAX: "10", RATE_LIMIT_FAIL_OPEN: "true" }, "6.6.6.6");
      assert(allowed === 201, "store error fails open only when RATE_LIMIT_FAIL_OPEN=true");
    }

    // 6. Rejection logs carry no payload/ciphertext
    {
      const logs: string[] = [];
      const origWarn = console.warn;
      console.warn = (...a: unknown[]) => { logs.push(a.join(" ")); };
      Date.now = () => 1_000_000_000_000;
      const db = makeDB();
      await submit(db, { RATE_LIMIT_MAX: "1" }, "7.7.7.7");
      await submit(db, { RATE_LIMIT_MAX: "1" }, "7.7.7.7"); // triggers 429 + warn
      console.warn = origWarn;
      const joined = logs.join("\n");
      assert(joined.includes("rate_exceeded"), "logs a sanitized rate_exceeded code");
      assert(!joined.includes(CIPHERTEXT_MARKER), "logs contain no ciphertext/payload");
      assert(!joined.includes("7.7.7.7"), "logs contain no raw client IP");
    }
  } finally {
    Date.now = realNow;
    Math.random = realRandom;
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.error("\n✘ TESTS FAILED\n"); process.exit(1); }
  console.log("\n✅ All rate-limit tests passed\n");
}

main();
