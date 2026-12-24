-- SealProof D1 / SQLite Schema
-- Zero-Knowledge Design: NO PDF bytes, NO document text, and NO private keys are ever stored.

CREATE TABLE IF NOT EXISTS transparency_logs (
  id TEXT PRIMARY KEY,
  seq INTEGER UNIQUE NOT NULL,
  doc_hash TEXT NOT NULL,
  file_name_label TEXT NOT NULL,
  signer_label TEXT NOT NULL,
  signer_org TEXT NOT NULL DEFAULT '',
  key_source TEXT NOT NULL,
  classical_alg TEXT NOT NULL,
  classical_sig_hash TEXT NOT NULL,
  classical_pubkey_fp TEXT NOT NULL,
  pq_alg TEXT NOT NULL,
  pq_sig_hash TEXT NOT NULL,
  pq_pubkey_fp TEXT NOT NULL,
  webauthn_bound INTEGER NOT NULL DEFAULT 0,
  envelope_id TEXT,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  tsa_gen_time TEXT NOT NULL,
  tsa_serial TEXT NOT NULL,
  tsa_token_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_logs_doc_hash ON transparency_logs(doc_hash);
CREATE INDEX IF NOT EXISTS idx_logs_envelope ON transparency_logs(envelope_id);
CREATE INDEX IF NOT EXISTS idx_logs_seq ON transparency_logs(seq DESC);

CREATE TABLE IF NOT EXISTS envelopes (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  doc_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_by TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS envelope_signers (
  id TEXT PRIMARY KEY,
  envelope_id TEXT NOT NULL,
  slot_order INTEGER NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'signer',
  invite_token TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL DEFAULT 'waiting',
  log_id TEXT,
  signed_at TEXT,
  FOREIGN KEY (envelope_id) REFERENCES envelopes(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_env_signers_env ON envelope_signers(envelope_id);
CREATE INDEX IF NOT EXISTS idx_env_signers_token ON envelope_signers(invite_token);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL DEFAULT 'integrator',
  status TEXT NOT NULL DEFAULT 'active',
  last_used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  outcome TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
