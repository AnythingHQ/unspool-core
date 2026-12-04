ALTER TABLE devices ADD COLUMN agreement_key text;
CREATE TABLE transfers (
    id text PRIMARY KEY,
    pair text NOT NULL REFERENCES pairs(id) ON DELETE CASCADE,
    sender text NOT NULL REFERENCES devices(id),
    receiver text NOT NULL REFERENCES devices(id),
    payload text NOT NULL,
    signature text NOT NULL,
    bytes bigint NOT NULL,
    chunks integer NOT NULL,
    state text NOT NULL CHECK (state IN ('uploading', 'ready', 'delivered', 'failed', 'cancelled')),
    receipt text,
    created_at bigint NOT NULL,
    expires bigint NOT NULL
);
CREATE INDEX transfers_receiver ON transfers(receiver, state);
CREATE INDEX transfers_sender ON transfers(sender, state);
CREATE INDEX transfers_pair ON transfers(pair);
CREATE INDEX transfers_expires ON transfers(expires);
CREATE TABLE transfer_chunks (
    transfer text NOT NULL REFERENCES transfers(id) ON DELETE CASCADE,
    idx integer NOT NULL,
    PRIMARY KEY (transfer, idx)
);
