-- CustardClient license server schema.
-- The server runs this automatically on start (CREATE TABLE IF NOT EXISTS).

CREATE TABLE IF NOT EXISTS license_keys (
  id             BIGSERIAL PRIMARY KEY,
  code           TEXT NOT NULL UNIQUE,
  code_norm      TEXT NOT NULL UNIQUE,
  prefix         TEXT NOT NULL DEFAULT 'CUST',
  plan           TEXT NOT NULL DEFAULT 'lifetime',
  max_devices    INTEGER NOT NULL DEFAULT 1,
  redeem_count   INTEGER NOT NULL DEFAULT 0,
  hwid           TEXT,
  revoked        BOOLEAN NOT NULL DEFAULT FALSE,
  expires_at     TIMESTAMPTZ,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_redeem_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS payloads (
  id         INTEGER PRIMARY KEY,
  version    TEXT NOT NULL,
  sha256     TEXT NOT NULL,
  size       BIGINT NOT NULL,
  filename   TEXT NOT NULL DEFAULT 'payload.zip',
  data       TEXT NOT NULL, -- legacy inline base64 (empty; payload lives in payload_chunks)
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS payload_chunks (
  payload_id INTEGER NOT NULL,
  idx        INTEGER NOT NULL,
  data       TEXT NOT NULL, -- base64 slice of the payload zip (3 MiB pieces)
  PRIMARY KEY (payload_id, idx)
);
