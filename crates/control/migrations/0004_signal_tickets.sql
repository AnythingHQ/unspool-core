CREATE TABLE signal_tickets (
    session_hash text PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    token_hash text UNIQUE NOT NULL,
    expires bigint NOT NULL
);
