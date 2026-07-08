-- Fixed-window rate-limit counters for /api/intake.
-- Stores only a salted hash of (IP + origin) and a per-window count — no raw IP,
-- no plaintext, no ciphertext. Rows are transient; stale windows are pruned
-- opportunistically by the Worker.

CREATE TABLE IF NOT EXISTS intake_rate_limits (
  bucket TEXT NOT NULL,         -- SHA-256(salt | ip | origin)
  window_start INTEGER NOT NULL, -- unix seconds, floored to the window
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket, window_start)
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON intake_rate_limits(window_start);
