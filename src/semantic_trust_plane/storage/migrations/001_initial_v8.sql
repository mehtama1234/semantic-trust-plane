-- Semantic Trust Plane v8.0.0 Initial Schema (SQLite + PostgreSQL compatible)

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    checksum TEXT NOT NULL,
    applied_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tenants (
    tenant_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    config_json TEXT NOT NULL DEFAULT '{}',
    created_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS receipt_ledger (
    tenant_id TEXT NOT NULL,
    idx INTEGER NOT NULL,
    timestamp_utc TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    PRIMARY KEY (tenant_id, idx)
);

CREATE INDEX IF NOT EXISTS idx_receipt_ledger_tenant ON receipt_ledger (tenant_id, idx);

CREATE TABLE IF NOT EXISTS kv_records (
    collection TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    data_json TEXT NOT NULL,
    updated_utc TEXT NOT NULL,
    PRIMARY KEY (collection, tenant_id, record_id)
);

CREATE INDEX IF NOT EXISTS idx_kv_records_col_tenant ON kv_records (collection, tenant_id);

CREATE TABLE IF NOT EXISTS kms_keys (
    kid TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    status TEXT NOT NULL,
    public_key_b64 TEXT NOT NULL,
    encrypted_seed_json TEXT NOT NULL,
    created_utc TEXT NOT NULL,
    rotated_utc TEXT
);

CREATE INDEX IF NOT EXISTS idx_kms_keys_tenant ON kms_keys (tenant_id, status);
