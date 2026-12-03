ALTER TABLE devices ADD COLUMN created_at bigint NOT NULL DEFAULT (EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::bigint);
CREATE INDEX sessions_device ON sessions(device);
