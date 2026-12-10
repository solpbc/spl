// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// Unit tests for external short-lived reach credential verification, per-kid
// algorithm pinning, strict claim/header/allow bounds, disjoint key isolation,
// and fail-closed REACH_ISSUER_JWKS parsing.

import { describe, expect, it } from "vitest";
import {
	MAX_ALLOW_BYTES,
	MAX_ALLOW_CONNS,
	MAX_REACH_CREDENTIAL_TTL_SECONDS,
	REACH_ISSUER,
	isFreeReachConfigured,
	mintServiceToken,
	verifyHomeCredential,
	verifyReachCredential,
} from "../src/tokens";
import { genSigningKeypair } from "./fixtures";
import {
	DEFAULT_TEST_ALLOW,
	DEFAULT_TEST_FP,
	genReachKeypair,
	mintReachJwt,
} from "./reach-fixture";

const AUD = "link.solstone.app";
const INSTANCE_ID = "01950123-4567-89ab-8cde-0123456789ab";

describe("verifyReachCredential and verifyHomeCredential", () => {
	it("admits a valid 24h credential with launch fixture allowance and supports 2-kid rollover", async () => {
		const k1 = await genReachKeypair("reach-kid-1");
		const k2 = await genReachKeypair("reach-kid-2");
		const combinedJwks = JSON.stringify({ keys: [k1.publicJwk, k2.publicJwk] });
		const now = 1_780_000_000;

		for (const key of [k1, k2]) {
			const minted = await mintReachJwt(key.privateJwkRaw, {
				instance_id: INSTANCE_ID,
				aud: AUD,
				iat: now,
				ttlSeconds: MAX_REACH_CREDENTIAL_TTL_SECONDS,
				allow: DEFAULT_TEST_ALLOW,
			});
			const verified = await verifyReachCredential(minted.jwt, {
				jwksRaw: combinedJwks,
				expectedAudience: AUD,
				now,
			});
			expect(verified.ok).toBe(true);
			if (verified.ok) {
				expect(verified.claims.iss).toBe(REACH_ISSUER);
				expect(verified.claims.aud).toBe(AUD);
				expect(verified.claims.sub).toBe(`home:${INSTANCE_ID}`);
				expect(verified.claims.exp - verified.claims.iat).toBe(86400);
				expect(verified.claims.allow).toEqual(DEFAULT_TEST_ALLOW);
			}
		}

		// Removing a compromised kid immediately rejects its credentials.
		const revoked = await mintReachJwt(k1.privateJwkRaw, {
			instance_id: INSTANCE_ID,
			aud: AUD,
			iat: now,
		});
		const afterRemoval = await verifyReachCredential(revoked.jwt, {
			jwksRaw: k2.jwksRaw,
			expectedAudience: AUD,
			now,
		});
		expect(afterRemoval).toEqual({ ok: false, reason: "unknown_kid" });
	});

	it("rejects every R2 claim, header, lifetime, allow, and algorithm-pinning violation", async () => {
		const reach = await genReachKeypair("reach-kid-1");
		const now = 1_780_000_000;
		const base = { instance_id: INSTANCE_ID, aud: AUD, iat: now, ttlSeconds: 3600 };

		const cases: Array<{
			name: string;
			mint: () => Promise<string>;
			jwksRaw?: string;
			expectedReason: string;
		}> = [
			{
				name: "wrong aud",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, aud: "spl.local" })).jwt,
				expectedReason: "wrong_audience",
			},
			{
				name: "wrong iss",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, iss: "other.example" })).jwt,
				expectedReason: "wrong_issuer",
			},
			{
				name: "unknown kid",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							headerOverrides: { kid: "unknown-kid" },
						})
					).jwt,
				expectedReason: "unknown_kid",
			},
			{
				name: "missing typ",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, omitHeaderKeys: ["typ"] })).jwt,
				expectedReason: "malformed",
			},
			{
				name: "wrong typ",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							headerOverrides: { typ: "JWT" },
						})
					).jwt,
				expectedReason: "malformed",
			},
			{
				name: "extra header key",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							headerOverrides: { crit: ["exp"] },
						})
					).jwt,
				expectedReason: "malformed",
			},
			{
				name: "extra claim",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							extraClaims: { account_id: "leak" },
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "missing claim",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, omitClaims: ["allow"] })).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "allow.v = 2",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							allow: { v: 2, conns: 8, bytes: 1000 },
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "extra key in allow",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							allow: { v: 1, conns: 8, bytes: 1000, enforce: false },
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "allow.bytes = 0",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							allow: { v: 1, conns: 8, bytes: 0 },
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "allow.bytes > 10^13",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							allow: { v: 1, conns: 8, bytes: MAX_ALLOW_BYTES + 1 },
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "allow.conns = 0",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							allow: { v: 1, conns: 0, bytes: 1000 },
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "allow.conns > 64",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							allow: { v: 1, conns: MAX_ALLOW_CONNS + 1, bytes: 1000 },
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "fractional allow values",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							allow: { v: 1, conns: 2.5, bytes: 1000.5 },
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "negative allow values",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							allow: { v: 1, conns: -1, bytes: -5 },
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "lifetime 86401 (exceeds 24h ceiling)",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, ttlSeconds: 86401 })).jwt,
				expectedReason: "too_long_lived",
			},
			{
				name: "exp <= iat",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, iat: now + 10, exp: now + 10 })).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "iat > now + 60",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, iat: now + 61, ttlSeconds: 3600 }))
						.jwt,
				expectedReason: "issued_future",
			},
			{
				name: "expired exp",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, iat: now - 3600, exp: now })).jwt,
				expectedReason: "expired",
			},
			{
				name: "scope = session.dial",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, scope: "session.dial" })).jwt,
				expectedReason: "wrong_scope",
			},
			{
				name: "sub != home:<instance_id>",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							sub: `instance:${INSTANCE_ID}`,
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "malformed ca_fp",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							ca_fp: `sha256:${"A".repeat(64)}`,
						})
					).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "malformed instance_id",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, instance_id: "bad" })).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "malformed jti",
				mint: async () =>
					(await mintReachJwt(reach.privateJwkRaw, { ...base, jti: "has space" })).jwt,
				expectedReason: "bad_claim",
			},
			{
				name: "kid pinned alg differs from header alg",
				mint: async () => (await mintReachJwt(reach.privateJwkRaw, base)).jwt,
				jwksRaw: JSON.stringify({ keys: [{ ...reach.publicJwk, alg: "ML-DSA-65" }] }),
				expectedReason: "bad_algorithm",
			},
			{
				name: "kid missing pinned alg",
				mint: async () => (await mintReachJwt(reach.privateJwkRaw, base)).jwt,
				jwksRaw: JSON.stringify({
					keys: [{ kty: "OKP", crv: "Ed25519", kid: reach.kid, x: reach.publicJwk.x }],
				}),
				expectedReason: "bad_algorithm",
			},
			{
				name: "unsupported pinned alg matching header alg (ML-DSA-65)",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							headerOverrides: { alg: "ML-DSA-65" },
						})
					).jwt,
				jwksRaw: JSON.stringify({ keys: [{ ...reach.publicJwk, alg: "ML-DSA-65" }] }),
				expectedReason: "bad_algorithm",
			},
			{
				name: "alg=none matching pinned none",
				mint: async () =>
					(
						await mintReachJwt(reach.privateJwkRaw, {
							...base,
							headerOverrides: { alg: "none" },
						})
					).jwt,
				jwksRaw: JSON.stringify({ keys: [{ ...reach.publicJwk, alg: "none" }] }),
				expectedReason: "bad_algorithm",
			},
			{
				name: "malformed JWK x fails closed without throwing",
				mint: async () => (await mintReachJwt(reach.privateJwkRaw, base)).jwt,
				jwksRaw: JSON.stringify({ keys: [{ ...reach.publicJwk, x: "not-a-valid-key" }] }),
				expectedReason: "bad_signature",
			},
			{
				name: "private JWK (with d) in REACH_ISSUER_JWKS rejected",
				mint: async () => (await mintReachJwt(reach.privateJwkRaw, base)).jwt,
				jwksRaw: JSON.stringify({ keys: [JSON.parse(reach.privateJwkRaw)] }),
				expectedReason: "bad_algorithm",
			},
		];

		for (const c of cases) {
			const res = await verifyReachCredential(await c.mint(), {
				jwksRaw: c.jwksRaw ?? reach.jwksRaw,
				expectedAudience: AUD,
				now,
			});
			expect(res, c.name).toEqual({ ok: false, reason: c.expectedReason });
		}
	});

	it("isolates relay and services keys strictly by iss (R3) and preserves malformed classification", async () => {
		const relay = await genSigningKeypair();
		const reach = await genReachKeypair("reach-kid-1");
		const now = 1_780_000_000;
		const env = {
			ISSUER: AUD,
			JWKS_PUBLIC: relay.jwksPublicRaw,
			REACH_ISSUER_JWKS: reach.jwksRaw,
		};

		// Services key signing a token claiming iss = relay issuer -> verified against JWKS_PUBLIC -> fail.
		const servicesWithRelayIss = await mintReachJwt(reach.privateJwkRaw, {
			instance_id: INSTANCE_ID,
			aud: "spl-relay",
			iss: AUD,
			iat: now,
		});
		expect((await verifyHomeCredential(servicesWithRelayIss.jwt, env, now)).ok).toBe(false);

		// Relay key signing a token claiming iss = services.solstone.app -> verified against REACH_ISSUER_JWKS -> fail.
		const relayWithServicesIss = await mintServiceToken(relay.privateJwkRaw, {
			instance_id: INSTANCE_ID,
			ca_fp: DEFAULT_TEST_FP,
			issuer: REACH_ISSUER,
			ttlSeconds: 3600,
			now,
		});
		expect((await verifyHomeCredential(relayWithServicesIss.jwt, env, now)).ok).toBe(false);

		// Malformed non-JWT input stays "malformed", never "wrong_issuer".
		expect(await verifyHomeCredential("not-a-jwt", env, now)).toEqual({
			ok: false,
			reason: "malformed",
		});
		expect(await verifyHomeCredential("a.b.c", env, now)).toEqual({
			ok: false,
			reason: "malformed",
		});

		// Valid legacy token -> authMode: "legacy"; valid free token -> authMode: "free".
		const legacy = await mintServiceToken(relay.privateJwkRaw, {
			instance_id: INSTANCE_ID,
			ca_fp: DEFAULT_TEST_FP,
			issuer: AUD,
			ttlSeconds: 3600,
			now,
		});
		const free = await mintReachJwt(reach.privateJwkRaw, {
			instance_id: INSTANCE_ID,
			aud: AUD,
			iat: now,
		});
		const legacyRes = await verifyHomeCredential(legacy.jwt, env, now);
		const freeRes = await verifyHomeCredential(free.jwt, env, now);
		expect(legacyRes.ok && legacyRes.authMode).toBe("legacy");
		expect(freeRes.ok && freeRes.authMode).toBe("free");
	});

	it("fails closed on isFreeReachConfigured for empty, malformed, unpinned, private, or colliding issuer configs", async () => {
		const reach = await genReachKeypair("reach-kid-1");
		expect(isFreeReachConfigured({ ISSUER: AUD, REACH_ISSUER_JWKS: reach.jwksRaw })).toBe(true);

		const badConfigs = [
			{ ISSUER: AUD, REACH_ISSUER_JWKS: undefined },
			{ ISSUER: AUD, REACH_ISSUER_JWKS: "" },
			{ ISSUER: AUD, REACH_ISSUER_JWKS: "   " },
			{ ISSUER: AUD, REACH_ISSUER_JWKS: "{not-json" },
			{ ISSUER: AUD, REACH_ISSUER_JWKS: "{}" },
			{ ISSUER: AUD, REACH_ISSUER_JWKS: JSON.stringify({ keys: [] }) },
			{
				ISSUER: AUD,
				REACH_ISSUER_JWKS: JSON.stringify({
					keys: [{ kty: "OKP", crv: "Ed25519", kid: "k1", x: reach.publicJwk.x }],
				}),
			},
			{
				ISSUER: AUD,
				REACH_ISSUER_JWKS: JSON.stringify({ keys: [JSON.parse(reach.privateJwkRaw)] }),
			},
			{ ISSUER: REACH_ISSUER, REACH_ISSUER_JWKS: reach.jwksRaw },
		];
		for (const cfg of badConfigs) {
			expect(isFreeReachConfigured(cfg)).toBe(false);
		}

		// When REACH_ISSUER_JWKS is unset (dark), a valid free credential is refused.
		const free = await mintReachJwt(reach.privateJwkRaw, {
			instance_id: INSTANCE_ID,
			aud: AUD,
		});
		const relay = await genSigningKeypair();
		const darkRes = await verifyHomeCredential(free.jwt, {
			ISSUER: AUD,
			JWKS_PUBLIC: relay.jwksPublicRaw,
			REACH_ISSUER_JWKS: undefined,
		});
		expect(darkRes).toEqual({ ok: false, reason: "wrong_issuer" });
	});
});
