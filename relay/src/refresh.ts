// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// Control-plane HTTPS endpoint: re-issues a device token from a client's current
// (or <=30-day-expired) device token by verifying the relay's OWN prior Ed25519
// signature; no attestation, no client cert, no QR; blind and stateless.
// It renews nothing for an instance whose home renews its own devices
// (access.ts) or for a rowless free-path home, returning recovery-only 410 so
// shipped clients keep their pairing for LAN/VPN recovery.

import { DEVICE_TOKEN_TTL_SECONDS } from "./enroll";
import type { Env } from "./env";
import { json, readJson } from "./http";
import { isFreeReachConfigured, mintDeviceToken, mintInstanceToken, verifyToken } from "./tokens";

const MAX_REFRESH_BYTES = 16 * 1024;
// 30-day reactive grace so a token that just lapsed can still re-issue without re-pairing.
const REFRESH_GRACE_SECONDS = 30 * 24 * 60 * 60;

interface RefreshBody {
	device_token?: string;
	protocol_version?: number;
}

interface RefreshInstanceState {
	hasRow: boolean;
	revoked: boolean;
	deviceRenewalAt: number | null;
}

export async function handleTokenRefresh(request: Request, env: Env): Promise<Response> {
	if (!env.SIGNING_JWK) return json({ error: "relay not provisioned" }, 503);

	// No entitlement check here: this mirrors /enroll/device, and the dial-path
	// gate still applies, so refresh confers no entitlement bypass.
	const read = await readJson<RefreshBody>(request, MAX_REFRESH_BYTES);
	if (!read.ok) {
		if (read.reason === "too_large") return json({ error: "request body too large" }, 413);
		return json({ error: "device_token required" }, 400);
	}
	const body = read.value;
	if (!body || typeof body !== "object" || Array.isArray(body))
		return json({ error: "invalid request" }, 400);
	if (body.protocol_version !== undefined && body.protocol_version !== 2)
		return json({ error: "unsupported protocol_version" }, 400);
	if (typeof body.device_token !== "string" || !body.device_token) {
		return json({ error: "device_token required" }, 400);
	}

	const result = await verifyToken(body.device_token, {
		jwksRaw: env.JWKS_PUBLIC,
		expectedIssuer: env.ISSUER,
		expectedScope: "session.dial",
		graceSeconds: REFRESH_GRACE_SECONDS,
	});
	if (!result.ok) {
		if (result.reason === "jwks_unavailable") return json({ error: "relay not provisioned" }, 503);
		if (result.reason === "expired") {
			// Shipped clients treat 401 {"reason":"expired"} as a definitive
			// pairing wipe. For an authentic relay-signed v2 capability whose
			// home is rowless (free path) or manages its own device renewal,
			// return recovery-only 410 at any age without minting anything.
			const authentic = await verifyToken(body.device_token, {
				jwksRaw: env.JWKS_PUBLIC,
				expectedIssuer: env.ISSUER,
				expectedScope: "session.dial",
				ignoreExpiry: true,
			});
			if (authentic.ok && authentic.claims.ver === 2) {
				const state = await loadRefreshInstanceState(env.DB, authentic.claims.instance_id);
				if (state.revoked) return json({ error: "instance revoked" }, 403);
				if (
					(state.hasRow && state.deviceRenewalAt !== null) ||
					(!state.hasRow && isFreeReachConfigured(env))
				) {
					return json({ error: "renew from home" }, 410);
				}
			}
		}
		return json({ error: "invalid device_token", reason: result.reason }, 401);
	}

	const { instance_id, device_fp } = result.claims;
	const device_id = result.claims.sub.slice("device:".length);

	// Admission is instance-bound; no per-device issuance state exists.
	const state = await loadRefreshInstanceState(env.DB, instance_id);
	if (state.revoked) return json({ error: "instance revoked" }, 403);
	if (!state.hasRow) {
		if (result.claims.ver === 2 && isFreeReachConfigured(env)) {
			return json({ error: "renew from home" }, 410);
		}
		return json({ error: "unknown instance_id" }, 404);
	}
	// 410, never 401 "expired", 403 or 404: shipped clients read those as
	// re-pair, while this one leaves the device dialing on the access it holds
	// until its next connection fetches fresh access from the home.
	if (state.deviceRenewalAt !== null) return json({ error: "renew from home" }, 410);

	const v2 = body.protocol_version === 2 || result.claims.ver === 2;
	const input = {
		instance_id,
		issuer: env.ISSUER,
		ttlSeconds: DEVICE_TOKEN_TTL_SECONDS,
	};
	const minted = v2
		? await mintInstanceToken(env.SIGNING_JWK, input)
		: await mintDeviceToken(env.SIGNING_JWK, {
				...input,
				device_id,
				device_fp: device_fp as string,
			});

	return json({
		...(v2 ? { protocol_version: 2 } : {}),
		device_token: minted.jwt,
		expires_at: new Date(minted.exp * 1000).toISOString(),
	});
}

async function loadRefreshInstanceState(
	db: D1Database,
	instanceId: string,
): Promise<RefreshInstanceState> {
	const row = await db
		.prepare(
			"SELECT (SELECT revoked_at FROM revoked_instances WHERE instance_id = ?) AS suspended_at, (SELECT revoked_at FROM instances WHERE instance_id = ?) AS legacy_revoked_at, (SELECT device_renewal_at FROM instances WHERE instance_id = ?) AS device_renewal_at, EXISTS(SELECT 1 FROM instances WHERE instance_id = ?) AS has_row",
		)
		.bind(instanceId, instanceId, instanceId, instanceId)
		.first<{
			suspended_at: number | null;
			legacy_revoked_at: number | null;
			device_renewal_at: number | null;
			has_row: number;
		}>();
	return {
		hasRow: row?.has_row === 1,
		revoked: row !== null && (row.suspended_at !== null || row.legacy_revoked_at !== null),
		deviceRenewalAt: row?.device_renewal_at ?? null,
	};
}
