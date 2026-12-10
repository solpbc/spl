// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// Shared D1 migration fixture for the integration test suite. Mirrors
// migrations/0001_init.sql — kept in sync by hand, which is fine because
// the schema is small and the tests exercise the live behavior.

export const migrations = [
	{
		name: "0001_init",
		queries: [
			`CREATE TABLE IF NOT EXISTS instances (
				instance_id       TEXT PRIMARY KEY,
				ca_fp             TEXT NOT NULL,
				ca_pubkey_pem     TEXT NOT NULL,
				home_label        TEXT,
				created_at        INTEGER NOT NULL,
				service_token_jti TEXT NOT NULL,
				rotated_at        INTEGER,
				revoked_at        INTEGER
			)`,
			`CREATE TABLE IF NOT EXISTS devices (
				device_jti       TEXT PRIMARY KEY,
				instance_id      TEXT NOT NULL,
				device_fp        TEXT NOT NULL,
				device_label     TEXT,
				created_at       INTEGER NOT NULL,
				revoked_at       INTEGER,
				attestation_jti  TEXT NOT NULL UNIQUE,
				FOREIGN KEY (instance_id) REFERENCES instances(instance_id)
			)`,
			"CREATE INDEX IF NOT EXISTS idx_devices_instance ON devices(instance_id)",
			"CREATE INDEX IF NOT EXISTS idx_devices_fp ON devices(instance_id, device_fp)",
		],
	},
	{
		name: "0002_devices_add_device_id",
		queries: ["ALTER TABLE devices ADD COLUMN device_id TEXT"],
	},
	{
		name: "0004_instances_totp_ca_unique",
		queries: [
			"ALTER TABLE instances ADD COLUMN totp_secret TEXT",
			"CREATE UNIQUE INDEX IF NOT EXISTS idx_instances_ca_fp ON instances(ca_fp)",
		],
	},
	{
		name: "0005_instances_entitled_until",
		queries: ["ALTER TABLE instances ADD COLUMN entitled_until INTEGER"],
	},
	{
		name: "0006_pending_grants",
		queries: [
			`CREATE TABLE IF NOT EXISTS pending_grants (
				instance_id    TEXT PRIMARY KEY,
				entitled_until INTEGER NOT NULL,
				updated_at     INTEGER NOT NULL
			)`,
		],
	},
	{
		name: "0007_drop_totp_secret",
		queries: ["ALTER TABLE instances DROP COLUMN totp_secret"],
	},
	{
		name: "0008_purge_operations",
		queries: [
			`CREATE TABLE IF NOT EXISTS purge_operations (
				operation_id_hash TEXT PRIMARY KEY,
				snapshot_digest  TEXT NOT NULL,
				state            TEXT NOT NULL CHECK (state IN ('retryable', 'complete')),
				expires_at       INTEGER NOT NULL,
				completed_at     INTEGER,
				CHECK (
					(state = 'retryable' AND completed_at IS NULL) OR
					(state = 'complete' AND completed_at IS NOT NULL)
				)
			)`,
		],
	},
	{
		name: "0009_purge_operations_confirmed",
		queries: [
			`CREATE TABLE purge_operations_0009 (
				operation_id_hash TEXT PRIMARY KEY,
				snapshot_digest  TEXT NOT NULL,
				state            TEXT NOT NULL CHECK (state IN ('retryable', 'complete', 'confirmed')),
				expires_at       INTEGER NOT NULL
			)`,
			"INSERT INTO purge_operations_0009 (operation_id_hash, snapshot_digest, state, expires_at) SELECT operation_id_hash, snapshot_digest, state, expires_at FROM purge_operations",
			"DROP TABLE purge_operations",
			"ALTER TABLE purge_operations_0009 RENAME TO purge_operations",
		],
	},
	{
		name: "0010_owner_purge_v1",
		queries: [
			`CREATE TABLE purge_operations_0010 (
				operation_id_hash TEXT PRIMARY KEY,
				request_digest    TEXT NOT NULL,
				disposition       TEXT NOT NULL CHECK (disposition IN ('retryable', 'complete', 'confirmed')),
				expires_at        INTEGER NOT NULL
			)`,
			"INSERT INTO purge_operations_0010 (operation_id_hash, request_digest, disposition, expires_at) SELECT operation_id_hash, snapshot_digest, state, expires_at FROM purge_operations WHERE 0",
			"DROP TABLE purge_operations",
			"ALTER TABLE purge_operations_0010 RENAME TO purge_operations",
		],
	},
	{
		name: "0011_relay_minimization",
		queries: ["DROP TABLE devices", "ALTER TABLE instances DROP COLUMN home_label"],
	},
	{
		name: "0012_instances_home_proof",
		queries: ["ALTER TABLE instances ADD COLUMN proof_iat INTEGER"],
	},
	{
		name: "0013_instances_device_renewal",
		queries: ["ALTER TABLE instances ADD COLUMN device_renewal_at INTEGER"],
	},
	{
		name: "0014_revoked_instances",
		queries: [
			`CREATE TABLE IF NOT EXISTS revoked_instances (
				instance_id TEXT PRIMARY KEY,
				revoked_at  INTEGER NOT NULL
			)`,
		],
	},
];
