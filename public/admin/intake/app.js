(function() {
  "use strict";

  // ═══════════════════════════════════════════════════════════════════════════
  // CRYPTO PRIMITIVES (ported from pqc-shared, browser-only)
  // ═══════════════════════════════════════════════════════════════════════════

  const te = new TextEncoder();
  const td = new TextDecoder();

  function toB64(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }

  function fromB64(str) {
    const bin = atob(str);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function toHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("");
  }

  function fromHex(hex) {
    const s = hex.startsWith("0x") ? hex.slice(2) : hex;
    const n = s.length % 2 ? "0" + s : s;
    const out = new Uint8Array(n.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(n.slice(i*2, i*2+2), 16);
    return out;
  }

  // HMAC-SHA256 using Web Crypto
  async function hmacSha256(key, data) {
    const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", k, data));
  }

  // HKDF-SHA256 (Extract + Expand, RFC 5869)
  async function hkdfSha256(ikm, salt, info, length) {
    salt = salt || new Uint8Array(32);
    info = info || new Uint8Array(0);
    length = length || 32;
    if (typeof salt === "string") salt = te.encode(salt);
    if (typeof info === "string") info = te.encode(info);

    // Extract
    const prk = await hmacSha256(salt, ikm);

    // Expand
    let t = new Uint8Array(0);
    const chunks = [];
    for (let i = 1; i <= Math.ceil(length / 32); i++) {
      const input = new Uint8Array(t.length + info.length + 1);
      input.set(t, 0);
      input.set(info, t.length);
      input[input.length - 1] = i;
      t = await hmacSha256(prk, input);
      chunks.push(t);
    }

    const out = new Uint8Array(length);
    let off = 0;
    for (const c of chunks) {
      out.set(c.subarray(0, length - off), off);
      off += c.length;
      if (off >= length) break;
    }
    return out;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // HYBRID DECRYPTION (browser-only, from pqc-shared/crypto/hybrid.ts)
  // ═══════════════════════════════════════════════════════════════════════════

  const LEGACY_V1_VERSIONS = ["omnituum.hybrid.v1", "pqc-demo.hybrid.v1"];
  const HYBRID_V2_VERSION = "omnituum.hybrid.v2";

  async function hybridDecrypt(envelope, secretKeys) {
    if (envelope.v === HYBRID_V2_VERSION) {
      return hybridDecryptV2(envelope, secretKeys);
    }
    if (LEGACY_V1_VERSIONS.includes(envelope.v)) {
      return hybridDecryptV1Legacy(envelope, secretKeys);
    }
    throw new Error("Unsupported envelope version: " + envelope.v);
  }

  // v2: AND-combined KEK — BOTH ML-KEM and X25519 shared secrets required, no
  // classical fallback. Mirrors pqc-shared combinedKekV2.
  async function hybridDecryptV2(envelope, secretKeys) {
    if (!window._kyberDecapsulate) {
      throw new Error(
        "Post-quantum decryption is unavailable in this browser, so this v2 " +
        "(AND-combined hybrid) envelope cannot be decrypted here."
      );
    }
    const kyberShared = await window._kyberDecapsulate(envelope.kyberKemCt, secretKeys.kyberSecB64);
    const x25519Shared = nacl.scalarMult(fromHex(secretKeys.x25519SecHex), fromHex(envelope.x25519Epk));
    const ikm = new Uint8Array(kyberShared.length + x25519Shared.length);
    ikm.set(kyberShared, 0);
    ikm.set(x25519Shared, kyberShared.length);
    const kek = await hkdfSha256(ikm, "omnituum/hybrid-v2", "wrap-ck|" + envelope.x25519Epk + "|" + envelope.kyberKemCt, 32);
    ikm.fill(0);
    const CK = nacl.secretbox.open(fromB64(envelope.ckWrap.wrapped), fromB64(envelope.ckWrap.nonce), kek);
    if (!CK) throw new Error("Could not unwrap content key (v2): wrong key or tampered envelope");
    const pt = nacl.secretbox.open(fromB64(envelope.ciphertext), fromB64(envelope.contentNonce), CK);
    if (!pt) throw new Error("Content authentication failed");
    return td.decode(pt);
  }

  // v1 LEGACY (read-only): independent per-primitive wraps.
  async function hybridDecryptV1Legacy(envelope, secretKeys) {
    const saltPrefix = envelope.v === "pqc-demo.hybrid.v1" ? "pqc-demo" : "omnituum";
    let CK = null;

    if (window._kyberDecapsulate) {
      try {
        const kyberShared = await window._kyberDecapsulate(envelope.kyberKemCt, secretKeys.kyberSecB64);
        const kyberKek = await hkdfSha256(kyberShared, saltPrefix + "/kyber", "wrap-ck", 32);
        CK = nacl.secretbox.open(fromB64(envelope.kyberWrap.wrapped), fromB64(envelope.kyberWrap.nonce), kyberKek);
      } catch (_) {
        // Kyber failed — fall through to X25519 (no raw error logged).
      }
    }

    if (!CK) {
      const shared = nacl.scalarMult(fromHex(secretKeys.x25519SecHex), fromHex(envelope.x25519Epk));
      const kek = await hkdfSha256(shared, saltPrefix + "/x25519", "wrap-ck", 32);
      CK = nacl.secretbox.open(fromB64(envelope.x25519Wrap.wrapped), fromB64(envelope.x25519Wrap.nonce), kek);
    }

    if (!CK) throw new Error("Could not unwrap content key");
    const pt = nacl.secretbox.open(fromB64(envelope.ciphertext), fromB64(envelope.contentNonce), CK);
    if (!pt) throw new Error("Content authentication failed");
    return td.decode(pt);
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // IDENTITY KEY PARSING
  // ═══════════════════════════════════════════════════════════════════════════

  /**
   * Parse an identity JSON file into secret keys.
   * Supports:
   *   - Flat HybridIdentity format (x25519SecHex, kyberSecB64 at root)
   *   - Nested golden format (keys.x25519.secret, keys.kyber.secret)
   *   - Vault format (identities[0] with keys)
   */
  function parseIdentityKeys(json) {
    // Flat format (HybridIdentity)
    if (json.x25519SecHex && json.kyberSecB64) {
      return { x25519SecHex: json.x25519SecHex, kyberSecB64: json.kyberSecB64 };
    }

    // Nested key format (golden test / org.identity.json)
    if (json.keys) {
      const x = json.keys.x25519;
      const k = json.keys.kyber;
      if (x && x.secret && k && k.secret) {
        return { x25519SecHex: x.secret, kyberSecB64: k.secret };
      }
    }

    // Vault format (decrypted vault with identities array)
    if (json.identities && Array.isArray(json.identities) && json.identities.length > 0) {
      const id = json.identities[0];
      if (id.x25519SecHex && id.kyberSecB64) {
        return { x25519SecHex: id.x25519SecHex, kyberSecB64: id.kyberSecB64 };
      }
    }

    throw new Error("Unrecognized identity file format");
  }

  function parseIdentityName(json) {
    return json.identity?.name || json.name || json.identities?.[0]?.name || "Unknown";
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // STATE
  // ═══════════════════════════════════════════════════════════════════════════

  let secretKeys = null;     // In-memory only, never persisted
  let currentItem = null;    // Currently viewed item (with encrypted_json)
  let decryptedText = null;  // Decrypted plaintext (in memory only)
  let allItems = [];         // Current page items
  let nextCursor = null;
  let cursorStack = [];      // For back pagination

  // ═══════════════════════════════════════════════════════════════════════════
  // DOM REFS
  // ═══════════════════════════════════════════════════════════════════════════

  const $ = (id) => document.getElementById(id);

  // ═══════════════════════════════════════════════════════════════════════════
  // API
  // ═══════════════════════════════════════════════════════════════════════════

  async function api(path, opts) {
    const res = await fetch("/api/admin/intake" + path, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || "API error");
    return data;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // TOAST
  // ═══════════════════════════════════════════════════════════════════════════

  function toast(msg, isError) {
    const el = $("toast");
    el.textContent = msg;
    el.className = "toast show" + (isError ? " error" : "");
    setTimeout(() => el.className = "toast", 2500);
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // KEY MANAGEMENT
  // ═══════════════════════════════════════════════════════════════════════════

  $("keyFile").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const json = JSON.parse(text);
      secretKeys = parseIdentityKeys(json);
      const name = parseIdentityName(json);
      $("keyDot").classList.add("loaded");
      $("keyLabel").textContent = "Key loaded: " + name;
      $("clearKey").style.display = "";
      $("decryptBtn").disabled = !currentItem;
      toast("Key loaded (in memory only)");
    } catch (err) {
      toast("Failed to parse key file: " + err.message, true);
    }
    e.target.value = ""; // allow re-selecting same file
  });

  $("clearKey").addEventListener("click", () => {
    secretKeys = null;
    decryptedText = null;
    $("keyDot").classList.remove("loaded");
    $("keyLabel").textContent = "No key loaded";
    $("clearKey").style.display = "none";
    $("decryptBtn").disabled = true;
    $("exportBtn").disabled = true;
    $("decryptOutput").style.display = "none";
    $("decryptOutput").textContent = "";
    toast("Key cleared from memory");
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // LIST VIEW
  // ═══════════════════════════════════════════════════════════════════════════

  async function loadList(cursor) {
    const body = $("listBody");
    body.innerHTML = '<tr><td colspan="6" class="loading">Loading...</td></tr>';
    try {
      const params = new URLSearchParams({ limit: "50" });
      if (cursor) params.set("cursor", cursor);
      const data = await api("?" + params.toString());
      allItems = data.items || [];
      nextCursor = data.nextCursor || null;
      renderList();
    } catch (err) {
      body.innerHTML = '<tr><td colspan="6" class="empty">Error: ' + escHtml(err.message) + '</td></tr>';
    }
  }

  function renderList() {
    const body = $("listBody");
    const filter = $("search").value.toLowerCase();
    const filtered = filter ? allItems.filter(it => it.id.includes(filter)) : allItems;

    if (!filtered.length) {
      body.innerHTML = '<tr><td colspan="6" class="empty">No submissions found</td></tr>';
      $("pagination").innerHTML = "";
      return;
    }

    body.innerHTML = filtered.map(it => {
      // Sanitize interpolated fields client-side rather than trusting the server.
      const safeId = String(it.id || "").replace(/[^a-f0-9]/gi, "").slice(0, 64);
      const safeStatus = String(it.status || "new").replace(/[^a-z0-9_-]/gi, "").slice(0, 32) || "new";
      return `
      <tr data-id="${safeId}">
        <td>${escHtml(formatDate(it.received_at))}</td>
        <td class="id-cell" title="${safeId}">${safeId.slice(0,12)}…</td>
        <td><span class="status status-${safeStatus}">${escHtml(safeStatus)}</span></td>
        <td>${formatSize(it.ciphertext_len)}</td>
        <td>${escHtml(it.ref || '—')}</td>
        <td>${it.processed_at ? escHtml(formatDate(it.processed_at)) : '—'}</td>
      </tr>
    `;
    }).join("");

    // Row click
    body.querySelectorAll("tr[data-id]").forEach(row => {
      row.addEventListener("click", () => openDetail(row.dataset.id));
    });

    // Pagination
    const pag = $("pagination");
    pag.innerHTML = "";
    if (cursorStack.length > 0) {
      const btn = document.createElement("button");
      btn.textContent = "Previous";
      btn.addEventListener("click", () => {
        const prev = cursorStack.pop();
        loadList(prev);
      });
      pag.appendChild(btn);
    }
    if (nextCursor) {
      const btn = document.createElement("button");
      btn.textContent = "Next";
      btn.addEventListener("click", () => {
        cursorStack.push(null); // save current position
        loadList(nextCursor);
      });
      pag.appendChild(btn);
    }
  }

  $("search").addEventListener("input", renderList);
  $("refreshBtn").addEventListener("click", () => {
    cursorStack = [];
    loadList();
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // DETAIL VIEW
  // ═══════════════════════════════════════════════════════════════════════════

  async function openDetail(id) {
    $("listView").classList.add("hidden");
    $("detailView").classList.add("active");
    $("decryptOutput").style.display = "none";
    $("decryptOutput").textContent = "";
    $("exportBtn").disabled = true;
    decryptedText = null;
    currentItem = null;

    const grid = $("metaGrid");
    grid.innerHTML = '<dt>Loading...</dt><dd></dd>';

    try {
      const data = await api("/" + id);
      currentItem = data.item;
      renderDetail();
    } catch (err) {
      grid.innerHTML = '<dt>Error</dt><dd>' + escHtml(err.message) + '</dd>';
    }
  }

  function renderDetail() {
    const it = currentItem;
    if (!it) return;

    const fields = [
      ["ID", it.id],
      ["Version", it.v],
      ["Received", formatDate(it.received_at)],
      ["Status", it.status || "new"],
      ["Ciphertext size", formatSize(it.encrypted_json?.length || 0)],
      ["IP hash", it.ip_hash || "—"],
      ["User agent", it.ua || "—"],
      ["Referrer", it.ref || "—"],
      ["Viewed at", it.viewed_at ? formatDate(it.viewed_at) : "—"],
      ["Processed at", it.processed_at ? formatDate(it.processed_at) : "—"],
      ["Note", it.note || "—"],
    ];

    $("metaGrid").innerHTML = fields.map(([k,v]) =>
      `<dt>${escHtml(k)}</dt><dd>${escHtml(String(v))}</dd>`
    ).join("");

    $("decryptBtn").disabled = !secretKeys;
    $("noteInput").value = it.note || "";

    // Update workflow buttons
    $("markProcessedBtn").disabled = it.status === "processed";
    $("unprocessBtn").disabled = it.status !== "processed";
  }

  $("backBtn").addEventListener("click", () => {
    $("detailView").classList.remove("active");
    $("listView").classList.remove("hidden");
    currentItem = null;
    decryptedText = null;
    $("decryptOutput").style.display = "none";
    $("decryptOutput").textContent = "";
    loadList(); // refresh to see updated status
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // DECRYPT
  // ═══════════════════════════════════════════════════════════════════════════

  $("decryptBtn").addEventListener("click", async () => {
    if (!secretKeys || !currentItem) return;
    $("decryptBtn").disabled = true;
    $("decryptBtn").textContent = "Decrypting...";
    try {
      const envelope = JSON.parse(currentItem.encrypted_json);
      const plaintext = await hybridDecrypt(envelope, secretKeys);

      // Try to pretty-print JSON
      try {
        const parsed = JSON.parse(plaintext);
        decryptedText = JSON.stringify(parsed, null, 2);
      } catch {
        decryptedText = plaintext;
      }

      $("decryptOutput").textContent = decryptedText;
      $("decryptOutput").style.display = "block";
      $("exportBtn").disabled = false;
      toast("Decrypted locally (plaintext is in browser memory only)");
    } catch (err) {
      $("decryptOutput").textContent = "Decryption failed: " + err.message;
      $("decryptOutput").style.display = "block";
      toast("Decryption failed: " + err.message, true);
    }
    $("decryptBtn").textContent = "Decrypt locally";
    $("decryptBtn").disabled = false;
  });

  $("exportBtn").addEventListener("click", () => {
    if (!decryptedText || !currentItem) return;
    const blob = new Blob([decryptedText], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "intake-" + currentItem.id.slice(0, 12) + "-decrypted.json";
    a.click();
    URL.revokeObjectURL(url);
    toast("Exported (local download only)");
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // WORKFLOW ACTIONS
  // ═══════════════════════════════════════════════════════════════════════════

  $("markProcessedBtn").addEventListener("click", async () => {
    if (!currentItem) return;
    try {
      const note = $("noteInput").value.trim() || undefined;
      await api("/" + currentItem.id + "/mark-processed", {
        method: "POST",
        body: JSON.stringify({ note }),
      });
      currentItem.status = "processed";
      currentItem.processed_at = new Date().toISOString();
      if (note) currentItem.note = note;
      renderDetail();
      toast("Marked as processed");
    } catch (err) {
      toast("Failed: " + err.message, true);
    }
  });

  $("unprocessBtn").addEventListener("click", async () => {
    if (!currentItem) return;
    try {
      await api("/" + currentItem.id + "/unprocess", {
        method: "POST",
        body: "{}",
      });
      currentItem.status = "new";
      currentItem.processed_at = null;
      renderDetail();
      toast("Reverted to new");
    } catch (err) {
      toast("Failed: " + err.message, true);
    }
  });

  $("saveNoteBtn").addEventListener("click", async () => {
    if (!currentItem) return;
    const note = $("noteInput").value.trim();
    try {
      await api("/" + currentItem.id + "/note", {
        method: "POST",
        body: JSON.stringify({ note }),
      });
      currentItem.note = note;
      renderDetail();
      toast("Note saved");
    } catch (err) {
      toast("Failed: " + err.message, true);
    }
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // HELPERS
  // ═══════════════════════════════════════════════════════════════════════════

  function escHtml(s) {
    const el = document.createElement("span");
    el.textContent = s;
    return el.innerHTML;
  }

  function formatDate(iso) {
    if (!iso) return "—";
    try { return new Date(iso + "Z").toLocaleString(); } catch { return iso; }
  }

  function formatSize(bytes) {
    if (!bytes) return "—";
    if (bytes < 1024) return bytes + " B";
    return (bytes / 1024).toFixed(1) + " KB";
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // Load ML-KEM-1024 for post-quantum decryption
  // ═══════════════════════════════════════════════════════════════════════════
  // MUST be the same primitive the client encrypts with: @noble/post-quantum
  // ml_kem1024 (FIPS 203). Vendored same-origin, pure JS (no WASM, no CDN).

  (async function tryLoadKyber() {
    try {
      const mod = await import("./vendor/mlkem1024.esm.js");
      if (mod && typeof mod.decapsulate === "function") {
        window._kyberDecapsulate = mod.decapsulate;
      }
    } catch (_) {
      // ML-KEM module failed to load — v2 decrypt reports a clear error; legacy
      // v1 x25519-only envelopes still decrypt.
    }
  })();

  // ═══════════════════════════════════════════════════════════════════════════
  // INIT
  // ═══════════════════════════════════════════════════════════════════════════

  loadList();
})();
