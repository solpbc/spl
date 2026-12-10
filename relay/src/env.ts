// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// Environment bindings shared across the Worker and the Durable Object.

export interface Env {
	// Durable Object namespace — one DO instance per home.
	INSTANCE: DurableObjectNamespace;

	// D1 database — instance admission, entitlement and purge receipts. Never
	// payload bytes.
	DB: D1Database;

	// Deployment environment, e.g. "development" or "production".
	ENVIRONMENT: string;

	// Expected JWT issuer for this deployment. Sol pbc hosted: "link.solstone.app".
	// Self-hosted: operator's domain. Tokens whose `iss` claim does not match
	// are rejected.
	ISSUER: string;

	// Pause only device enrollment while draining old issuance attempts.
	ENROLLMENT_PAUSED?: string;

	// JWT signing layer secrets — provisioned via `wrangler secret put`.
	// See ../docs/signing-keys.md for the lifecycle and ../proto/tokens.md
	// for the wire format.
	//
	// SIGNING_JWK is the PRIVATE Ed25519 JWK used to mint service/device
	// tokens at the /enroll/* control-plane endpoints.
	//
	// JWKS_PUBLIC is a JSON envelope { "keys": [<public JWK>, ...] } used
	// to verify tokens on every WebSocket upgrade. JWKS supports multi-key
	// rotation via `kid` lookup.
	SIGNING_JWK?: string;
	JWKS_PUBLIC?: string;

	// Canonical owner-purge v1 HMAC keys — provisioned via `wrangler secret put`
	// and never committed. Both retained key versions must be present while v1
	// accepts them; they authenticate request, confirmation, and response frames.
	OWNER_PURGE_HMAC_KEY_V1?: string;
	OWNER_PURGE_HMAC_KEY_V2?: string;

	// Canonical owner-purge v1 internal bearer secret — provisioned via
	// `wrangler secret put PURGE_SECRET`; never committed. It remains separate
	// from the admin grant credential because purge is destructive and
	// irreversible. This existing name/value is retained pending cross-service
	// confirmation with the account-side implementation; it is not a new secret.
	PURGE_SECRET?: string;

	// Owner-purge origin check: a service binding to the account portal's
	// OwnerPurgeOrigin entrypoint, which answers whether the portal originated a
	// purge. Optional: a relay without it (any self-hosted relay) skips the check,
	// and its readiness says so.
	ORIGINATOR?: OwnerPurgeOriginator;

	// Admin grant endpoint bearer secret — provisioned via
	// `wrangler secret put GRANT_SECRET`; never committed.
	GRANT_SECRET?: string;
	GRANT_SECRET_PREVIOUS?: string;

	// Session entitlement gate. Only the exact string "true" enables the gate;
	// unset/off by default so self-hosted relays are unaffected.
	ENTITLEMENT_REQUIRED?: string;

	// Presence-hold reconnect. Only the exact string "true" enables holding a
	// dial WS open when no home is listening (instead of 503); unset/off by
	// default so behavior is unchanged. See proto/session.md §reconnect-semantics.
	PRESENCE_HOLD_ENABLED?: string;

	// Home possession proof. Only the exact string "true" makes every
	// /enroll/home call carry a proof. Unset, an unproven instance may still
	// enroll or renew unsigned, while an instance that has proven possession
	// once never accepts an unsigned call again. See proto/tokens.md
	// § proof of possession.
	HOME_PROOF_REQUIRED?: string;

	// Public JWKS envelope for short-lived external reach credentials issued by
	// services.solstone.app. Each key entry pins its own algorithm (`alg`).
	// Unset/empty keeps the accountless free credential path dark/off so
	// self-hosted and legacy deployments are unaffected.
	REACH_ISSUER_JWKS?: string;

	// Per-issuance allowance enforcement switch for free-path credentials.
	// Only the exact string "true" refuses tunnels past `allow.conns` or closes
	// tunnels past `allow.bytes`; unset/off counts and admits.
	SPL_ALLOWANCE_ENFORCED?: string;
}

export interface OwnerPurgeOriginFrame {
	version: number;
	key_version: number;
	service: string;
	operation_id: string;
	issued_at: number;
	integrity: string;
}

export interface OwnerPurgeOriginator {
	originated(frame: OwnerPurgeOriginFrame): Promise<{ originated: boolean }>;
}
