CREATE TABLE challenges (
    nonce_hash text PRIMARY KEY,
    expires bigint NOT NULL
);
CREATE TABLE devices (
    id text PRIMARY KEY,
    public_key text NOT NULL
);
CREATE TABLE accounts (root text PRIMARY KEY);
CREATE TABLE sessions (
    token_hash text PRIMARY KEY,
    device text NOT NULL REFERENCES devices(id),
    expires bigint NOT NULL
);
CREATE TABLE pairs (
    id text PRIMARY KEY,
    capability_hash text NOT NULL,
    mac text NOT NULL REFERENCES devices(id),
    phone text REFERENCES devices(id),
    root text REFERENCES accounts(root),
    expires bigint NOT NULL,
    transcript text,
    phone_signature text,
    mac_signature text,
    active boolean NOT NULL DEFAULT false,
    revoked boolean NOT NULL DEFAULT false
);
CREATE INDEX pairs_mac ON pairs(mac);
CREATE INDEX pairs_phone ON pairs(phone);
CREATE INDEX pairs_root ON pairs(root);
CREATE TABLE google_flows (
    state_hash text PRIMARY KEY,
    verifier text NOT NULL,
    nonce text NOT NULL,
    root text REFERENCES accounts(root) ON DELETE CASCADE,
    ciphertext text,
    expires bigint NOT NULL
);
CREATE TABLE recoveries (
    subject text PRIMARY KEY,
    root text UNIQUE NOT NULL REFERENCES accounts(root) ON DELETE CASCADE,
    ciphertext text NOT NULL
);
CREATE TABLE recovery_tickets (
    token_hash text PRIMARY KEY,
    root text NOT NULL REFERENCES accounts(root) ON DELETE CASCADE,
    expires bigint NOT NULL
);
