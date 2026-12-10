-- Independent rowless-safe operator suspension for instances without a legacy D1 row.
CREATE TABLE IF NOT EXISTS revoked_instances (
	instance_id TEXT PRIMARY KEY,
	revoked_at  INTEGER NOT NULL
);
