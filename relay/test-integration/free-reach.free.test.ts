// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// End-to-end Workers integration tests for the accountless free credential path
// under production-like gates (ENTITLEMENT_REQUIRED="true",
// PRESENCE_HOLD_ENABLED="true", HOME_PROOF_REQUIRED="true", REACH_ISSUER_JWKS
// with two active kids, GRANT_SECRET + GRANT_SECRET_PREVIOUS, owner-purge keys)
// with SPL_ALLOWANCE_ENFORCED left unset (default off).

import { SELF, env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { deriveJid, fingerprintDer, pemToDer } from "../src/attestation";
import type { Env } from "../src/env";
import { type FreeCounter, type FreeLease, freeCounterKey } from "../src/instance-do";
import {
	canonicalizeOwnerPurgeJson,
	ownerPurgeIntegrityFrame,
	ownerPurgeRequestDigest,
} from "../src/purge";
import { handleSetSuspension } from "../src/suspension";
import {
	REACH_ISSUER,
	base64UrlDecode,
	base64UrlEncode,
	mintDeviceToken,
	mintInstanceToken,
	mintServiceToken,
} from "../src/tokens";
import { genCaKeypair, mintEnrollProof } from "../test/fixtures";
import { DEFAULT_TEST_ALLOW, DEFAULT_TEST_FP, mintReachJwt } from "../test/reach-fixture";
import { applyRelayD1Migrations } from "./apply-migrations";

interface FreeTestEnv extends Env {
	SIGNING_JWK: string;
	JWKS_PUBLIC: string;
	REACH_ISSUER_JWKS: string;
	TEST_REACH_SIGNING_JWK_1: string;
	TEST_REACH_SIGNING_JWK_2: string;
	GRANT_SECRET: string;
	GRANT_SECRET_PREVIOUS: string;
	ENTITLEMENT_REQUIRED: string;
	PRESENCE_HOLD_ENABLED: string;
	HOME_PROOF_REQUIRED: string;
	PURGE_SECRET: string;
	OWNER_PURGE_HMAC_KEY_V1: string;
	OWNER_PURGE_HMAC_KEY_V2: string;
}

const testEnv = env as unknown as FreeTestEnv;

type CounterInspectable = {
	freeLeaseCache: FreeLease | null | undefined;
	counterBuffers: Map<string, unknown>;
};

beforeAll(async () => {
	await applyRelayD1Migrations();
});

function newInstanceId(): string {
	return crypto.randomUUID();
}

function rkFor(label: string): string {
	const bytes = new TextEncoder().encode(label);
	const out = new Uint8Array(16);
	for (let i = 0; i < bytes.length; i++) out[i % out.length] ^= bytes[i];
	return Array.from(out, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function mintFreeCred(
	instanceId: string,
	options: {
		signingKey?: string;
		iat?: number;
		exp?: number;
		ttlSeconds?: number;
		allow?: { v: 1; conns: number; bytes: number };
		ca_fp?: string;
		aud?: string;
		iss?: string;
		scope?: string;
		sub?: string;
		jti?: string;
		extraClaims?: Record<string, unknown>;
		headerOverrides?: Record<string, unknown>;
	} = {},
) {
	return mintReachJwt(options.signingKey ?? testEnv.TEST_REACH_SIGNING_JWK_1, {
		instance_id: instanceId,
		aud: options.aud ?? env.ISSUER,
		ca_fp: options.ca_fp ?? DEFAULT_TEST_FP,
		iss: options.iss,
		scope: options.scope,
		sub: options.sub,
		iat: options.iat,
		exp: options.exp,
		ttlSeconds: options.ttlSeconds ?? 86400,
		jti: options.jti,
		allow: options.allow ?? DEFAULT_TEST_ALLOW,
		extraClaims: options.extraClaims,
		headerOverrides: options.headerOverrides,
	});
}

function wsFetch(url: string, token?: string, extraHeaders?: HeadersInit): Promise<Response> {
	const headers = new Headers({ Upgrade: "websocket", ...(extraHeaders ?? {}) });
	if (token !== undefined) headers.set("Authorization", `Bearer ${token}`);
	return SELF.fetch(url, { headers });
}

async function wsOpen(url: string, token?: string, extraHeaders?: HeadersInit): Promise<WebSocket> {
	const res = await wsFetch(url, token, extraHeaders);
	if (!res.webSocket) {
		throw new Error(`no webSocket on response: status=${res.status} body=${await res.text()}`);
	}
	const ws = res.webSocket;
	ws.accept();
	return ws;
}

function pairFetch(path: string, options: { rk?: string; token?: string } = {}): Promise<Response> {
	const headers = new Headers({ Upgrade: "websocket" });
	if (options.rk !== undefined) headers.set("Sec-Pair-Key", options.rk);
	if (options.token !== undefined) headers.set("Authorization", `Bearer ${options.token}`);
	return SELF.fetch(`http://spl.test${path}`, { headers });
}

async function pairOpen(path: string, options: { rk: string; token?: string }): Promise<WebSocket> {
	const res = await pairFetch(path, options);
	if (!res.webSocket) {
		throw new Error(`no webSocket on response: status=${res.status} body=${await res.text()}`);
	}
	const ws = res.webSocket;
	ws.accept();
	return ws;
}

function onMessage(ws: WebSocket): Promise<string | ArrayBuffer> {
	ws.binaryType = "arraybuffer";
	return new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error("onMessage timeout")), 5000);
		ws.addEventListener(
			"message",
			(ev) => {
				clearTimeout(timer);
				resolve(ev.data);
			},
			{ once: true },
		);
		ws.addEventListener(
			"close",
			() => {
				clearTimeout(timer);
				reject(new Error("socket closed before message"));
			},
			{ once: true },
		);
	});
}

function onClose(ws: WebSocket): Promise<number> {
	return new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error("onClose timeout")), 5000);
		ws.addEventListener(
			"close",
			(ev) => {
				clearTimeout(timer);
				resolve(ev.code);
			},
			{ once: true },
		);
	});
}

function parseIncoming(signal: string | ArrayBuffer): string {
	expect(typeof signal).toBe("string");
	const parsed = JSON.parse(signal as string) as { type: string; tunnel_id: string };
	expect(parsed.type).toBe("incoming");
	expect(parsed.tunnel_id).toBeTruthy();
	return parsed.tunnel_id;
}

function postJson(path: string, body: unknown, headers: HeadersInit = {}): Promise<Response> {
	return SELF.fetch(`http://spl.test${path}`, {
		method: "POST",
		headers: { "content-type": "application/json", ...headers },
		body: JSON.stringify(body),
	});
}

function postSuspension(body: unknown, bearer = env.GRANT_SECRET): Promise<Response> {
	return postJson("/admin/suspension", body, { Authorization: `Bearer ${bearer}` });
}

function getSuspension(id: string, bearer = env.GRANT_SECRET): Promise<Response> {
	return SELF.fetch(`http://spl.test/admin/suspension/${id}`, {
		headers: { Authorization: `Bearer ${bearer}` },
	});
}

function postEntitlement(body: unknown, bearer = env.GRANT_SECRET): Promise<Response> {
	return postJson("/admin/entitlement", body, { Authorization: `Bearer ${bearer}` });
}

async function enrollProvenLegacyHome(): Promise<{
	instanceId: string;
	ca: Awaited<ReturnType<typeof genCaKeypair>>;
	caFp: string;
	serviceToken: string;
}> {
	const ca = await genCaKeypair();
	const caKey = await crypto.subtle.importKey(
		"spki",
		pemToDer(ca.pubPem) as Uint8Array,
		{ name: "ECDSA", namedCurve: "P-256" },
		true,
		["verify"],
	);
	const instanceId = await deriveJid(caKey);
	const caFp = await fingerprintDer(pemToDer(ca.pubPem) as Uint8Array);
	const proof = await mintEnrollProof({
		caPrivateKey: ca.privateKey,
		instanceId,
		audience: "spl.test",
	});
	const res = await postJson("/enroll/home", {
		instance_id: instanceId,
		ca_pubkey: ca.pubPem,
		proof,
	});
	expect(res.status).toBe(200);
	const body = (await res.json()) as { service_token: string };
	return { instanceId, ca, caFp, serviceToken: body.service_token };
}

async function mintAccessCapability(
	serviceToken: string,
	homeRenewal = false,
): Promise<{ status: number; deviceToken?: string; body: Record<string, unknown> }> {
	const res = await postJson(
		"/token/access",
		{ service_token: serviceToken },
		homeRenewal ? { "SPL-Device-Renewal": "home" } : {},
	);
	const body = (await res.json()) as Record<string, unknown>;
	return {
		status: res.status,
		deviceToken: typeof body.device_token === "string" ? body.device_token : undefined,
		body,
	};
}

async function buildSignedPurgeSubmit(instanceIds: string[], nowMs = Date.now()) {
	const association_snapshot = { instance_ids: instanceIds };
	const request_digest = await ownerPurgeRequestDigest(1, 2, "relay", association_snapshot);
	const unsigned = {
		version: 1,
		key_version: 2,
		operation_id: `op-${crypto.randomUUID()}`,
		service: "relay",
		association_snapshot,
		request_digest,
		issued_at: nowMs,
		expires_at: nowMs + 60_000,
	};
	const frame = ownerPurgeIntegrityFrame(
		"solpbc-owner-purge-v1:relay:request",
		canonicalizeOwnerPurgeJson(unsigned),
	);
	const key = await crypto.subtle.importKey(
		"raw",
		new TextEncoder().encode(env.OWNER_PURGE_HMAC_KEY_V2),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	);
	const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, frame));
	return {
		envelope: {
			...unsigned,
			integrity: base64UrlEncode(sig),
		},
	};
}

async function coarseKey(res: Response): Promise<string> {
	const headers = Array.from(res.headers.entries())
		.sort(([a], [b]) => a.localeCompare(b))
		.map(([k, v]) => `${k}:${v}`)
		.join(",");
	return `${res.status}|${headers}|${await res.text()}`;
}

async function countTableRows(table: string, instanceId: string): Promise<number> {
	const row = await env.DB.prepare(`SELECT COUNT(*) AS count FROM ${table} WHERE instance_id = ?`)
		.bind(instanceId)
		.first<{ count: number }>();
	return row?.count ?? 0;
}

async function sleep(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

describe("AC-R1 / I8: rowless free admission, end-to-end tunneling, pairing, and key rollover", () => {
	it("admits a rowless home across listen, /token/access, regular tunnel, and pair-window with ENTITLEMENT_REQUIRED=true", async () => {
		const instanceId = newInstanceId();
		const cred1 = await mintFreeCred(instanceId, { signingKey: testEnv.TEST_REACH_SIGNING_JWK_1 });
		const cred2 = await mintFreeCred(instanceId, { signingKey: testEnv.TEST_REACH_SIGNING_JWK_2 });

		// Both rollover kids admit without any D1 instances row.
		const access = await mintAccessCapability(cred1.jwt, true);
		expect(access.status).toBe(200);
		expect(access.body.protocol_version).toBe(2);
		expect(access.deviceToken).toBeTruthy();
		const claims = JSON.parse(
			new TextDecoder().decode(base64UrlDecode((access.deviceToken as string).split(".")[1])),
		) as Record<string, unknown>;
		expect(Object.keys(claims).sort()).toEqual(
			["aud", "exp", "iat", "instance_id", "iss", "jti", "scope", "sub", "ver"].sort(),
		);
		expect(claims.ver).toBe(2);
		expect(claims.instance_id).toBe(instanceId);
		expect(await countTableRows("instances", instanceId)).toBe(0);

		// Regular free tunnel end-to-end byte exchange using kid-2 on listen/tunnel.
		const home = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, cred2.jwt);
		const incoming = onMessage(home);
		const mobile = await wsOpen(
			`http://spl.test/session/dial?instance=${instanceId}`,
			access.deviceToken,
		);
		const tunnelId = parseIncoming(await incoming);
		const homeTunnel = await wsOpen(
			`http://spl.test/tunnel/${tunnelId}?instance=${instanceId}`,
			cred2.jwt,
		);

		const toHome = onMessage(homeTunnel);
		mobile.send("hello free home");
		expect(await toHome).toBe("hello free home");

		const toMobile = onMessage(mobile);
		homeTunnel.send("hello free phone");
		expect(await toMobile).toBe("hello free phone");

		homeTunnel.close(1000, "done");
		mobile.close(1000, "done");
		home.close(1000, "done");

		// Rowless free pair-window + pair-dial + pairing /tunnel/<id> byte exchange.
		const rk = rkFor(`free-pair-${instanceId}`);
		const pw = await pairOpen("/session/pair-window", { rk, token: cred1.jwt });
		const pairIncoming = onMessage(pw);
		const pairMobile = await pairOpen("/session/pair-dial", { rk });
		const pairTunnelId = parseIncoming(await pairIncoming);
		const pairHome = await pairOpen(`/tunnel/${pairTunnelId}`, { rk, token: cred1.jwt });

		const pairToHome = onMessage(pairHome);
		pairMobile.send("pair-hello");
		expect(await pairToHome).toBe("pair-hello");

		const pairToMobile = onMessage(pairMobile);
		pairHome.send("pair-ack");
		expect(await pairToMobile).toBe("pair-ack");

		pairHome.close(1000, "done");
		pairMobile.close(1000, "done");
		pw.close(1000, "done");

		// Still 0 rows created in D1 instances.
		expect(await countTableRows("instances", instanceId)).toBe(0);
	});

	it("syncs device_renewal_at on an existing migrated legacy row when free /token/access sends SPL-Device-Renewal: home", async () => {
		const legacy = await enrollProvenLegacyHome();
		const free = await mintFreeCred(legacy.instanceId, { ca_fp: legacy.caFp });

		const before = await env.DB.prepare(
			"SELECT device_renewal_at FROM instances WHERE instance_id = ?",
		)
			.bind(legacy.instanceId)
			.first<{ device_renewal_at: number | null }>();
		expect(before?.device_renewal_at).toBeNull();

		const res = await mintAccessCapability(free.jwt, true);
		expect(res.status).toBe(200);

		const after = await env.DB.prepare(
			"SELECT device_renewal_at FROM instances WHERE instance_id = ?",
		)
			.bind(legacy.instanceId)
			.first<{ device_renewal_at: number | null }>();
		expect(after?.device_renewal_at).not.toBeNull();
	});
});

describe("AC-R2 / AC-R3 / AC-R4: strict route, claim, key, and query-param isolation", () => {
	it("rejects cross-instance, query-token, wrong-aud, >24h TTL, and cross-key tokens with 401", async () => {
		const homeA = newInstanceId();
		const homeB = newInstanceId();
		const validA = await mintFreeCred(homeA);

		// Cross-instance presentation on listen and tunnel -> 401.
		expect(
			(await wsFetch(`http://spl.test/session/listen?instance=${homeB}`, validA.jwt)).status,
		).toBe(401);
		expect((await wsFetch(`http://spl.test/tunnel/t1?instance=${homeB}`, validA.jwt)).status).toBe(
			401,
		);

		// ?token= query parameter refused on home listen route -> 401.
		expect(
			(
				await SELF.fetch(
					`http://spl.test/session/listen?instance=${homeA}&token=${encodeURIComponent(validA.jwt)}`,
					{ headers: { Upgrade: "websocket" } },
				)
			).status,
		).toBe(401);

		// 86401s lifetime -> 401.
		const tooLong = await mintFreeCred(homeA, { ttlSeconds: 86401 });
		expect(
			(await wsFetch(`http://spl.test/session/listen?instance=${homeA}`, tooLong.jwt)).status,
		).toBe(401);

		// R3: services key claiming relay iss, and relay key claiming services iss -> 401.
		const svcClaimingRelay = await mintFreeCred(homeA, { iss: env.ISSUER, aud: "spl-relay" });
		const relayClaimingSvc = await mintServiceToken(env.SIGNING_JWK, {
			instance_id: homeA,
			ca_fp: DEFAULT_TEST_FP,
			issuer: REACH_ISSUER,
			ttlSeconds: 3600,
		});
		expect(
			(await wsFetch(`http://spl.test/session/listen?instance=${homeA}`, svcClaimingRelay.jwt))
				.status,
		).toBe(401);
		expect(
			(await wsFetch(`http://spl.test/session/listen?instance=${homeA}`, relayClaimingSvc.jwt))
				.status,
		).toBe(401);
	});

	it("refuses a services-key JWT across dial, refresh, enroll, admin, and purge routes (R4)", async () => {
		const legacy = await enrollProvenLegacyHome();
		const svcCred = await mintFreeCred(legacy.instanceId, { ca_fp: legacy.caFp });
		const svcDialScope = await mintFreeCred(legacy.instanceId, {
			ca_fp: legacy.caFp,
			scope: "session.dial",
		});

		expect(
			(await wsFetch(`http://spl.test/session/dial?instance=${legacy.instanceId}`, svcCred.jwt))
				.status,
		).toBe(401);
		expect(
			(
				await wsFetch(
					`http://spl.test/session/dial?instance=${legacy.instanceId}`,
					svcDialScope.jwt,
				)
			).status,
		).toBe(401);
		expect((await postJson("/token/refresh", { device_token: svcCred.jwt })).status).toBe(401);
		expect((await postJson("/token/refresh", { device_token: svcDialScope.jwt })).status).toBe(401);

		// /enroll/home with services JWT as proof -> 401.
		const enrollHomeRes = await postJson("/enroll/home", {
			instance_id: legacy.instanceId,
			ca_pubkey: legacy.ca.pubPem,
			proof: svcCred.jwt,
		});
		expect(enrollHomeRes.status).toBe(401);

		// /enroll/device with services JWT as home_attestation -> 401.
		const enrollDeviceRes = await postJson("/enroll/device", {
			instance_id: legacy.instanceId,
			home_attestation: svcCred.jwt,
		});
		expect(enrollDeviceRes.status).toBe(401);

		// Admin & purge routes reject services JWT as bearer -> 401.
		expect(
			(await postEntitlement({ instance_id: legacy.instanceId, entitled_until: 0 }, svcCred.jwt))
				.status,
		).toBe(401);
		expect(
			(await postSuspension({ instance_id: legacy.instanceId, suspended: true }, svcCred.jwt))
				.status,
		).toBe(401);
		expect((await getSuspension(legacy.instanceId, svcCred.jwt)).status).toBe(401);
		expect(
			(
				await SELF.fetch("http://spl.test/admin/instances", {
					headers: { Authorization: `Bearer ${svcCred.jwt}` },
				})
			).status,
		).toBe(401);
		expect(
			(
				await SELF.fetch(`http://spl.test/admin/instances/${legacy.instanceId}`, {
					headers: { Authorization: `Bearer ${svcCred.jwt}` },
				})
			).status,
		).toBe(401);
		expect(
			(
				await SELF.fetch("https://relay.internal/internal/deletion/purge", {
					method: "POST",
					headers: {
						Authorization: `Bearer ${svcCred.jwt}`,
						"content-type": "application/json",
					},
					body: JSON.stringify({}),
				})
			).status,
		).toBe(401);
		expect(
			(
				await SELF.fetch("https://relay.internal/internal/deletion/purge/confirm", {
					method: "POST",
					headers: {
						Authorization: `Bearer ${svcCred.jwt}`,
						"content-type": "application/json",
					},
					body: JSON.stringify({}),
				})
			).status,
		).toBe(401);
		const nonce = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
		expect(
			(
				await SELF.fetch("http://spl.test/internal/deletion/purge/ready", {
					headers: {
						Authorization: `Bearer ${svcCred.jwt}`,
						"x-owner-purge-readiness-nonce": nonce,
					},
				})
			).status,
		).toBe(401);
	});
});

describe("AC-R5: independent rowless suspension, live pairing-tunnel close, and unsuspension cleanup", () => {
	it("closes live listener, tunnel, open pair window, and live pairing tunnel (even after pair_window closed), returns 403 on auth routes and coarse 401 on anonymous pair-dial, and removes operator state on unsuspension", async () => {
		const instanceId = newInstanceId();
		const cred = await mintFreeCred(instanceId);
		const access = await mintAccessCapability(cred.jwt);
		expect(access.status).toBe(200);
		const dialToken = access.deviceToken as string;

		// 1. Live free listener + live regular tunnel.
		const home = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, cred.jwt);
		const incoming = onMessage(home);
		const mobile = await wsOpen(`http://spl.test/session/dial?instance=${instanceId}`, dialToken);
		const tunnelId = parseIncoming(await incoming);
		const homeTunnel = await wsOpen(
			`http://spl.test/tunnel/${tunnelId}?instance=${instanceId}`,
			cred.jwt,
		);

		// 2. Open pair window on RK1 (replaced once to verify replaced close does not unregister RK1).
		const rk1 = rkFor(`suspend-rk1-${instanceId}`);
		const pw1Old = await pairOpen("/session/pair-window", { rk: rk1, token: cred.jwt });
		const pw1OldClose = onClose(pw1Old);
		const pw1 = await pairOpen("/session/pair-window", { rk: rk1, token: cred.jwt });
		expect(await pw1OldClose).toBe(1000);

		// 3. Live pairing tunnel on RK2 where pair_window has ALREADY closed while pairing tunnel stays live!
		const rk2 = rkFor(`suspend-rk2-${instanceId}`);
		const pw2 = await pairOpen("/session/pair-window", { rk: rk2, token: cred.jwt });
		const pw2Incoming = onMessage(pw2);
		const pairMobile = await pairOpen("/session/pair-dial", { rk: rk2 });
		const pairTunnelId = parseIncoming(await pw2Incoming);
		const pairHome = await pairOpen(`/tunnel/${pairTunnelId}`, { rk: rk2, token: cred.jwt });
		const pw2Close = onClose(pw2);
		pw2.close(1000, "window_done_tunnel_live");
		await pw2Close;

		// Verify instanceId-DO stores zero raw RK bytes while windows/tunnels are registered.
		const instanceStub = env.INSTANCE.get(env.INSTANCE.idFromName(instanceId));
		const storedWhileOpen = await runInDurableObject(instanceStub, async (_inst, state) => {
			const entries = await state.storage.list();
			return JSON.stringify([...entries.entries()]);
		});
		expect(storedWhileOpen).not.toContain(rk1);
		expect(storedWhileOpen).not.toContain(rk2);

		// Inject one bogus/failing RK-DO ID into pair_windows to prove Promise.allSettled still closes real windows!
		await runInDurableObject(instanceStub, async (_inst, state) => {
			const pwMap = (await state.storage.get<Record<string, number>>("pair_windows")) ?? {};
			pwMap["not-a-valid-do-id"] = Date.now() + 60_000;
			await state.storage.put("pair_windows", pwMap);
		});

		const closes = [home, mobile, homeTunnel, pw1, pairMobile, pairHome].map(onClose);

		// Suspend using GRANT_SECRET_PREVIOUS (verifies rotation overlap too).
		const suspendRes = await postSuspension(
			{ instance_id: instanceId, suspended: true },
			env.GRANT_SECRET_PREVIOUS,
		);
		expect(suspendRes.status).toBe(200);
		expect(await suspendRes.json()).toEqual({ ok: true, suspended: true });
		expect(await Promise.all(closes)).toEqual([4401, 4401, 4401, 4401, 4401, 4401]);

		// Verify D1: 1 row in revoked_instances, 0 rows in instances.
		expect(await countTableRows("revoked_instances", instanceId)).toBe(1);
		expect(await countTableRows("instances", instanceId)).toBe(0);

		// Verify GET /admin/suspension/<id> and 0 storage keys + null alarm on instanceId-DO.
		const showSusp = await getSuspension(instanceId);
		expect(showSusp.status).toBe(200);
		const suspBody = (await showSusp.json()) as {
			instance_id: string;
			suspended: boolean;
			revoked_at: number | null;
		};
		expect(suspBody.instance_id).toBe(instanceId);
		expect(suspBody.suspended).toBe(true);
		expect(typeof suspBody.revoked_at).toBe("number");

		const postSuspendDoState = await runInDurableObject(instanceStub, async (_inst, state) => ({
			keys: (await state.storage.list()).size,
			alarm: await state.storage.getAlarm(),
		}));
		expect(postSuspendDoState).toEqual({ keys: 0, alarm: null });

		// Fresh credential still gets 403 across ALL authenticated routes.
		const freshCred = await mintFreeCred(instanceId);
		expect(
			(await wsFetch(`http://spl.test/session/listen?instance=${instanceId}`, freshCred.jwt))
				.status,
		).toBe(403);
		expect(
			(await wsFetch(`http://spl.test/tunnel/t99?instance=${instanceId}`, freshCred.jwt)).status,
		).toBe(403);
		expect(
			(await wsFetch(`http://spl.test/session/dial?instance=${instanceId}`, dialToken)).status,
		).toBe(403);
		expect(
			(await pairFetch("/session/pair-window", { rk: rkFor("new-rk"), token: freshCred.jwt }))
				.status,
		).toBe(403);
		expect((await pairFetch("/tunnel/t99", { rk: rk1, token: freshCred.jwt })).status).toBe(403);
		expect((await mintAccessCapability(freshCred.jwt)).status).toBe(403);
		expect((await postJson("/token/refresh", { device_token: dialToken })).status).toBe(403);

		// Suspended rowless jid cannot enroll via /enroll/home or /enroll/device (403).
		const ca = await genCaKeypair();
		const proof = await mintEnrollProof({
			caPrivateKey: ca.privateKey,
			instanceId,
			audience: "spl.test",
		});
		expect(
			(
				await postJson("/enroll/home", {
					instance_id: instanceId,
					ca_pubkey: ca.pubPem,
					proof,
				})
			).status,
		).toBe(403);
		expect(
			(
				await postJson("/enroll/device", {
					instance_id: instanceId,
					home_attestation: "unused",
				})
			).status,
		).toBe(403);

		// Anonymous /session/pair-dial keeps byte-identical coarse 401 matching no_window.
		const noWindow = await pairFetch("/session/pair-dial", { rk: rkFor("never-opened") });
		const suspendedPairDial = await pairFetch("/session/pair-dial", { rk: rk1 });
		expect(await coarseKey(suspendedPairDial)).toBe(await coarseKey(noWindow));

		// Unsuspend -> removes operator-only state from revoked_instances completely (0 rows) and restores admission.
		const unsuspendRes = await postSuspension({ instance_id: instanceId, suspended: false });
		expect(unsuspendRes.status).toBe(200);
		expect(await unsuspendRes.json()).toEqual({ ok: true, suspended: false });
		expect(await countTableRows("revoked_instances", instanceId)).toBe(0);
		expect(await countTableRows("instances", instanceId)).toBe(0);

		const showAfter = await getSuspension(instanceId);
		expect(await showAfter.json()).toEqual({
			instance_id: instanceId,
			suspended: false,
			revoked_at: null,
		});

		const restoredHome = await wsOpen(
			`http://spl.test/session/listen?instance=${instanceId}`,
			freshCred.jwt,
		);
		restoredHome.close(1000, "done");
	});

	it("rejects unprovisioned GRANT_SECRET with 503 and malformed/unauthorized suspension calls with 400/401", async () => {
		const unprovisioned = await handleSetSuspension(
			new Request("http://spl.test/admin/suspension", {
				method: "POST",
				headers: { "content-type": "application/json", Authorization: "Bearer anything" },
				body: JSON.stringify({ instance_id: newInstanceId(), suspended: true }),
			}),
			{ ...env, GRANT_SECRET: undefined } as unknown as Env,
		);
		expect(unprovisioned.status).toBe(503);

		expect(
			(await postSuspension({ instance_id: newInstanceId(), suspended: true }, "wrong")).status,
		).toBe(401);
		expect((await postSuspension({ instance_id: "bad", suspended: true })).status).toBe(400);
		expect((await postSuspension({ instance_id: newInstanceId(), suspended: "yes" })).status).toBe(
			400,
		);
		expect(
			(await postSuspension({ instance_id: newInstanceId(), suspended: true, extra: 1 })).status,
		).toBe(400);
	});

	it("preserves a pre-existing independent legacy revocation across suspend/unsuspend and idempotent repeats, while still toggling suspension cleanly for non-revoked legacy rows", async () => {
		const now = Math.floor(Date.now() / 1000);
		// Case A: legacy instance with a pre-existing independent instances.revoked_at.
		const legacyRevoked = await enrollProvenLegacyHome();
		expect(
			(await postEntitlement({ instance_id: legacyRevoked.instanceId, entitled_until: now + 3600 }))
				.status,
		).toBe(200);
		const preExistingRevokedAt = now - 7200;
		const freeCred = await mintFreeCred(legacyRevoked.instanceId, { ca_fp: legacyRevoked.caFp });
		const dialToken = (await mintAccessCapability(freeCred.jwt)).deviceToken as string;

		await env.DB.prepare("UPDATE instances SET revoked_at = ? WHERE instance_id = ?")
			.bind(preExistingRevokedAt, legacyRevoked.instanceId)
			.run();

		// Suspend twice (idempotent repeat) then unsuspend twice (idempotent repeat).
		for (let i = 0; i < 2; i++) {
			const res = await postSuspension({ instance_id: legacyRevoked.instanceId, suspended: true });
			expect(res.status).toBe(200);
			expect(await res.json()).toEqual({ ok: true, suspended: true });
			expect(await countTableRows("revoked_instances", legacyRevoked.instanceId)).toBe(1);
		}
		for (let i = 0; i < 2; i++) {
			const res = await postSuspension({ instance_id: legacyRevoked.instanceId, suspended: false });
			expect(res.status).toBe(200);
			expect(await res.json()).toEqual({ ok: true, suspended: true });
			expect(await countTableRows("revoked_instances", legacyRevoked.instanceId)).toBe(0);
		}

		// Pre-existing instances.revoked_at is preserved verbatim in D1 and admin views.
		const dbRow = await env.DB.prepare("SELECT revoked_at FROM instances WHERE instance_id = ?")
			.bind(legacyRevoked.instanceId)
			.first<{ revoked_at: number | null }>();
		expect(dbRow?.revoked_at).toBe(preExistingRevokedAt);

		const showSusp = await getSuspension(legacyRevoked.instanceId);
		expect(showSusp.status).toBe(200);
		expect(await showSusp.json()).toEqual({
			instance_id: legacyRevoked.instanceId,
			suspended: true,
			revoked_at: preExistingRevokedAt,
		});

		const showInst = await SELF.fetch(
			`http://spl.test/admin/instances/${legacyRevoked.instanceId}`,
			{ headers: { Authorization: `Bearer ${env.GRANT_SECRET}` } },
		);
		expect(showInst.status).toBe(200);
		const instBody = (await showInst.json()) as Record<string, unknown>;
		expect(Object.keys(instBody).sort()).toEqual(
			[
				"instance_id",
				"ca_fp",
				"created_at",
				"rotated_at",
				"revoked_at",
				"entitled_until",
				"entitled",
			].sort(),
		);
		expect(instBody.revoked_at).toBe(preExistingRevokedAt);
		expect(instBody.entitled).toBe(false);

		// Legacy and free routes remain blocked with 403 after unsuspending operator-only state.
		expect(
			(
				await wsFetch(
					`http://spl.test/session/listen?instance=${legacyRevoked.instanceId}`,
					legacyRevoked.serviceToken,
				)
			).status,
		).toBe(403);
		expect(
			(
				await wsFetch(
					`http://spl.test/session/listen?instance=${legacyRevoked.instanceId}`,
					freeCred.jwt,
				)
			).status,
		).toBe(403);
		expect((await mintAccessCapability(freeCred.jwt)).status).toBe(403);
		expect((await postJson("/token/refresh", { device_token: dialToken })).status).toBe(403);
		expect(
			(
				await wsFetch(
					`http://spl.test/session/dial?instance=${legacyRevoked.instanceId}`,
					dialToken,
				)
			).status,
		).toBe(403);

		// Case B: non-revoked entitled legacy row suspends (reflected in /admin/instances without mutating instances.revoked_at) and unsuspends cleanly.
		const cleanLegacy = await enrollProvenLegacyHome();
		expect(
			(await postEntitlement({ instance_id: cleanLegacy.instanceId, entitled_until: now + 3600 }))
				.status,
		).toBe(200);

		for (let i = 0; i < 2; i++) {
			const res = await postSuspension({ instance_id: cleanLegacy.instanceId, suspended: true });
			expect(res.status).toBe(200);
			expect(await res.json()).toEqual({ ok: true, suspended: true });
		}
		const cleanDbDuring = await env.DB.prepare(
			"SELECT revoked_at FROM instances WHERE instance_id = ?",
		)
			.bind(cleanLegacy.instanceId)
			.first<{ revoked_at: number | null }>();
		expect(cleanDbDuring?.revoked_at).toBeNull();

		const cleanViewDuring = (await (
			await SELF.fetch(`http://spl.test/admin/instances/${cleanLegacy.instanceId}`, {
				headers: { Authorization: `Bearer ${env.GRANT_SECRET}` },
			})
		).json()) as Record<string, unknown>;
		expect(cleanViewDuring.revoked_at).not.toBeNull();
		expect(cleanViewDuring.entitled).toBe(false);
		expect(
			(
				await wsFetch(
					`http://spl.test/session/listen?instance=${cleanLegacy.instanceId}`,
					cleanLegacy.serviceToken,
				)
			).status,
		).toBe(403);

		for (let i = 0; i < 2; i++) {
			const res = await postSuspension({ instance_id: cleanLegacy.instanceId, suspended: false });
			expect(res.status).toBe(200);
			expect(await res.json()).toEqual({ ok: true, suspended: false });
		}
		expect(await countTableRows("revoked_instances", cleanLegacy.instanceId)).toBe(0);
		const cleanViewAfter = (await (
			await SELF.fetch(`http://spl.test/admin/instances/${cleanLegacy.instanceId}`, {
				headers: { Authorization: `Bearer ${env.GRANT_SECRET}` },
			})
		).json()) as Record<string, unknown>;
		expect(cleanViewAfter.revoked_at).toBeNull();
		expect(cleanViewAfter.entitled).toBe(true);

		const restored = await wsOpen(
			`http://spl.test/session/listen?instance=${cleanLegacy.instanceId}`,
			cleanLegacy.serviceToken,
		);
		restored.close(1000, "done");
	});
});

describe("AC-R6: early renewal overlap, active attribution, surviving tunnels past old exp, and no ping-pong reset", () => {
	it("keeps a C1-opened tunnel alive past C2 renewal AND C1.exp, attributes continued traffic to C2, deletes C1 counter at C1.exp, and prevents C1/C2 ping-pong reset", async () => {
		vi.useFakeTimers();
		const T = Math.floor(Date.now() / 1000) + 60;
		vi.setSystemTime(T * 1000);
		try {
			const instanceId = newInstanceId();
			// Small allow.bytes = 40 so checkpoint threshold is 20 bytes (verifies DO storage persistence too).
			const smallAllow = { v: 1 as const, conns: 8, bytes: 40 };
			const c1 = await mintFreeCred(instanceId, {
				iat: T,
				ttlSeconds: 86400,
				allow: smallAllow,
			});
			const c2 = await mintFreeCred(instanceId, {
				iat: T + 43200,
				ttlSeconds: 86400,
				allow: smallAllow,
			});
			const access = await mintAccessCapability(c1.jwt);
			const dialToken = access.deviceToken as string;

			// Open listener & tunnel under C1.
			const listen1 = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, c1.jwt);
			const incoming1 = onMessage(listen1);
			const mobile1 = await wsOpen(
				`http://spl.test/session/dial?instance=${instanceId}`,
				dialToken,
			);
			const tid1 = parseIncoming(await incoming1);
			const homeTunnel1 = await wsOpen(
				`http://spl.test/tunnel/${tid1}?instance=${instanceId}`,
				c1.jwt,
			);

			// Forward 25 bytes under C1 (>20B checkpoint -> persisted in free_counter:<jti1>).
			const p1 = "1".repeat(25);
			const recv1 = onMessage(homeTunnel1);
			mobile1.send(p1);
			expect(await recv1).toBe(p1);

			// Advance 12h (halfway) and renew with C2.
			vi.setSystemTime((T + 43200) * 1000);
			const listen1Close = onClose(listen1);
			const listen2 = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, c2.jwt);
			expect(await listen1Close).toBe(1000);

			// In-flight /tunnel/<id> arriving with still-unexpired C1 right after C2 re-listen attaches & attributes to C2!
			const incoming2 = onMessage(listen2);
			const mobile2 = await wsOpen(
				`http://spl.test/session/dial?instance=${instanceId}`,
				dialToken,
			);
			const tid2 = parseIncoming(await incoming2);
			const homeTunnel2 = await wsOpen(
				`http://spl.test/tunnel/${tid2}?instance=${instanceId}`,
				c1.jwt,
			);
			const pInFlight = "f".repeat(22);
			const recvInFlight = onMessage(homeTunnel2);
			mobile2.send(pInFlight);
			expect(await recvInFlight).toBe(pInFlight);

			// Existing C1-opened tunnel continues forwarding 25 bytes, attributed to C2 (NOT C1).
			const p2 = "2".repeat(25);
			const recv2 = onMessage(mobile1);
			homeTunnel1.send(p2);
			expect(await recv2).toBe(p2);

			const stub = env.INSTANCE.get(env.INSTANCE.idFromName(instanceId));
			const beforeC1Exp = await runInDurableObject(stub, async (_inst, state) => ({
				c1: await state.storage.get<FreeCounter>(freeCounterKey(c1.jti)),
				c2: await state.storage.get<FreeCounter>(freeCounterKey(c2.jti)),
				lease: await state.storage.get<FreeLease>("free_lease"),
				alarm: await state.storage.getAlarm(),
			}));
			expect(beforeC1Exp.c1?.bytes_forwarded).toBe(25);
			expect(beforeC1Exp.c2?.bytes_forwarded).toBe(47); // 22 + 25
			expect(beforeC1Exp.lease?.jti).toBe(c2.jti);
			expect(beforeC1Exp.alarm).toBe(c1.exp * 1000);

			// Ping-pong check: re-listening with C1 before C1.exp does NOT reset C1's 25-byte counter!
			const listen2Close = onClose(listen2);
			const listenPingPong = await wsOpen(
				`http://spl.test/session/listen?instance=${instanceId}`,
				c1.jwt,
			);
			expect(await listen2Close).toBe(1000);
			const c1AfterPingPong = await runInDurableObject(stub, async (_inst, state) =>
				state.storage.get<FreeCounter>(freeCounterKey(c1.jti)),
			);
			expect(c1AfterPingPong?.bytes_forwarded).toBe(25);

			// Switch back to C2 so C2 is active when C1 expires.
			const listenPingClose = onClose(listenPingPong);
			const listen3 = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, c2.jwt);
			expect(await listenPingClose).toBe(1000);

			// Advance past C1.exp and run DO alarm: C1's counter MUST be deleted, NOTHING closes, alarm reschedules to C2.exp!
			vi.setSystemTime((c1.exp + 1) * 1000);
			expect(await runDurableObjectAlarm(stub)).toBe(true);

			const afterC1Exp = await runInDurableObject(stub, async (_inst, state) => ({
				c1: await state.storage.get<FreeCounter>(freeCounterKey(c1.jti)),
				c2: await state.storage.get<FreeCounter>(freeCounterKey(c2.jti)),
				lease: await state.storage.get<FreeLease>("free_lease"),
				alarm: await state.storage.getAlarm(),
			}));
			expect(afterC1Exp.c1).toBeUndefined();
			expect(afterC1Exp.lease?.jti).toBe(c2.jti);
			expect(afterC1Exp.alarm).toBe(c2.exp * 1000);

			// Original C1-opened tunnel STILL flows past C1.exp and attributes new bytes to C2!
			const p3 = "3".repeat(23);
			const recv3 = onMessage(homeTunnel1);
			mobile1.send(p3);
			expect(await recv3).toBe(p3);

			const c2Final = await runInDurableObject(stub, async (_inst, state) =>
				state.storage.get<FreeCounter>(freeCounterKey(c2.jti)),
			);
			expect(c2Final?.bytes_forwarded).toBe(70); // 47 + 23

			homeTunnel1.close(1000, "done");
			mobile1.close(1000, "done");
			homeTunnel2.close(1000, "done");
			mobile2.close(1000, "done");
			listen3.close(1000, "done");
		} finally {
			vi.useRealTimers();
		}
	});
});

describe("AC-R7 / AC12: zero-traffic expiry, empty SQLite baseline, hibernation proof, and pair-window expiry", () => {
	it("closes 24h listener (4401) and tunnel (1013) via DO alarm with zero traffic, resets SQLite to 4096B empty baseline, and never resurrects counters across hibernation", async () => {
		vi.useFakeTimers();
		const T = Math.floor(Date.now() / 1000) + 60;
		vi.setSystemTime(T * 1000);
		try {
			const instanceId = newInstanceId();
			const cred = await mintFreeCred(instanceId, { iat: T, ttlSeconds: 86400 });
			const access = await mintAccessCapability(cred.jwt);
			const dialToken = access.deviceToken as string;

			const home = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, cred.jwt);
			const incoming = onMessage(home);
			const mobile = await wsOpen(`http://spl.test/session/dial?instance=${instanceId}`, dialToken);
			const tunnelId = parseIncoming(await incoming);
			const homeTunnel = await wsOpen(
				`http://spl.test/tunnel/${tunnelId}?instance=${instanceId}`,
				cred.jwt,
			);

			const ping = onMessage(homeTunnel);
			mobile.send("hello before expiry");
			expect(await ping).toBe("hello before expiry");

			const stub = env.INSTANCE.get(env.INSTANCE.idFromName(instanceId));
			const beforeExpiry = await runInDurableObject(stub, async (_inst, state) => ({
				alarm: await state.storage.getAlarm(),
				keys: (await state.storage.list()).size,
			}));
			expect(beforeExpiry.alarm).toBe((T + 86400) * 1000);
			expect(beforeExpiry.keys).toBeGreaterThanOrEqual(2);

			const homeClose = onClose(home);
			const mobileClose = onClose(mobile);
			const tunnelClose = onClose(homeTunnel);

			// Advance to exact T + 24h and fire DO alarm with zero further traffic.
			vi.setSystemTime((T + 86400) * 1000);
			expect(await runDurableObjectAlarm(stub)).toBe(true);
			expect(await homeClose).toBe(4401);
			expect(await mobileClose).toBe(1013);
			expect(await tunnelClose).toBe(1013);

			// Allow any async close callbacks to settle, then verify 0 storage keys, null alarm, and 4096B empty SQLite baseline.
			await vi.advanceTimersByTimeAsync(50);
			const afterExpiry = await runInDurableObject(stub, async (inst, state) => {
				const inspect = inst as unknown as CounterInspectable;
				// Also simulate hibernation eviction of in-memory caches.
				inspect.freeLeaseCache = undefined;
				inspect.counterBuffers.clear();
				return {
					keys: (await state.storage.list()).size,
					alarm: await state.storage.getAlarm(),
					dbSize: state.storage.sql.databaseSize,
				};
			});
			expect(afterExpiry).toEqual({ keys: 0, alarm: null, dbSize: 4096 });

			// Re-opening after expiry + hibernation starts cleanly with 0 bytes / 0 peak_conns.
			const fresh = await mintFreeCred(instanceId, { iat: T + 86405, ttlSeconds: 86400 });
			vi.setSystemTime((T + 86405) * 1000);
			const woke = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, fresh.jwt);
			const freshState = await runInDurableObject(stub, async (_inst, state) => ({
				counter: await state.storage.get<FreeCounter>(freeCounterKey(fresh.jti)),
				allKeys: [...(await state.storage.list()).keys()],
			}));
			expect(freshState.counter).toEqual({
				jti: fresh.jti,
				exp: fresh.exp,
				bytes_forwarded: 0,
				peak_conns: 0,
			});
			expect(freshState.allKeys).not.toContain(freeCounterKey(cred.jti));
			woke.close(1000, "done");
		} finally {
			vi.useRealTimers();
		}
	});

	it("expires a short-TTL free credential on real wall clock and leaves 0 keys after clean turn-off + alarm", async () => {
		const instanceId = newInstanceId();
		const nowSec = Math.floor(Date.now() / 1000);
		const shortCred = await mintFreeCred(instanceId, { iat: nowSec, ttlSeconds: 3 });

		const home = await wsOpen(
			`http://spl.test/session/listen?instance=${instanceId}`,
			shortCred.jwt,
		);
		// Owner turns off cleanly before expiry.
		const homeClose = onClose(home);
		home.close(1000, "owner_turn_off");
		await homeClose;

		const stub = env.INSTANCE.get(env.INSTANCE.idFromName(instanceId));
		const beforeAlarm = await runInDurableObject(stub, async (_inst, state) => ({
			keys: (await state.storage.list()).size,
			alarm: await state.storage.getAlarm(),
		}));
		expect(beforeAlarm.keys).toBeGreaterThanOrEqual(2);
		expect(beforeAlarm.alarm).toBe(shortCred.exp * 1000);

		// Wait for workerd's real wall-clock DO alarm to fire with zero traffic.
		await vi.waitFor(
			async () => {
				const after = await runInDurableObject(stub, async (_inst, state) => ({
					keys: (await state.storage.list()).size,
					alarm: await state.storage.getAlarm(),
					dbSize: state.storage.sql.databaseSize,
				}));
				expect(after).toEqual({ keys: 0, alarm: null, dbSize: 4096 });
			},
			{ timeout: 6000, interval: 100 },
		);
	});

	it("bounds a free pair-window and free pairing tunnel to claims.exp (< 7m) on both alarm and lazy pair-dial, leaving 0 keys on both DOs", async () => {
		vi.useFakeTimers();
		const T = Math.floor(Date.now() / 1000) + 60;
		vi.setSystemTime(T * 1000);
		try {
			const instanceId = newInstanceId();
			const cred = await mintFreeCred(instanceId, { iat: T, ttlSeconds: 120 }); // 2m < 7m

			// Case A: Alarm expires open pair window + live free pairing tunnel at claims.exp.
			const rkA = rkFor(`pair-exp-alarm-${instanceId}`);
			const pwA = await pairOpen("/session/pair-window", { rk: rkA, token: cred.jwt });
			const incA = onMessage(pwA);
			const mobA = await pairOpen("/session/pair-dial", { rk: rkA });
			const tidA = parseIncoming(await incA);
			const homeA = await pairOpen(`/tunnel/${tidA}`, { rk: rkA, token: cred.jwt });

			const rkStubA = env.INSTANCE.get(env.INSTANCE.idFromName(rkA));
			const instStub = env.INSTANCE.get(env.INSTANCE.idFromName(instanceId));
			expect(await runInDurableObject(rkStubA, (_i, s) => s.storage.getAlarm())).toBe(
				cred.exp * 1000,
			);

			const closesA = [pwA, mobA, homeA].map(onClose);
			vi.setSystemTime((cred.exp + 1) * 1000);
			expect(await runDurableObjectAlarm(rkStubA)).toBe(true);
			expect(await Promise.all(closesA)).toEqual([1000, 1013, 1013]);

			expect(
				await runInDurableObject(rkStubA, async (_i, s) => ({
					keys: (await s.storage.list()).size,
					alarm: await s.storage.getAlarm(),
				})),
			).toEqual({ keys: 0, alarm: null });
			expect(
				await runInDurableObject(instStub, async (_i, s) => ({
					keys: (await s.storage.list()).size,
					alarm: await s.storage.getAlarm(),
				})),
			).toEqual({ keys: 0, alarm: null });

			// Case B: Lazy expiry on /session/pair-dial before alarm runs -> coarse 401 and 0 keys.
			const T2 = T + 1000;
			vi.setSystemTime(T2 * 1000);
			const cred2 = await mintFreeCred(instanceId, { iat: T2, ttlSeconds: 60 });
			const rkB = rkFor(`pair-exp-lazy-${instanceId}`);
			const pwB = await pairOpen("/session/pair-window", { rk: rkB, token: cred2.jwt });
			const pwBClose = onClose(pwB);

			vi.setSystemTime((cred2.exp + 1) * 1000);
			const dialRes = await pairFetch("/session/pair-dial", { rk: rkB });
			expect(dialRes.status).toBe(401);
			expect(await pwBClose).toBe(1000);

			const rkStubB = env.INSTANCE.get(env.INSTANCE.idFromName(rkB));
			expect(
				await runInDurableObject(rkStubB, async (_i, s) => ({
					keys: (await s.storage.list()).size,
					alarm: await s.storage.getAlarm(),
				})),
			).toEqual({ keys: 0, alarm: null });
			expect(
				await runInDurableObject(instStub, async (_i, s) => ({
					keys: (await s.storage.list()).size,
					alarm: await s.storage.getAlarm(),
				})),
			).toEqual({ keys: 0, alarm: null });
		} finally {
			vi.useRealTimers();
		}
	});
});

describe("AC-R8: offline dial 503, turn-off closing tunnels, outage wake, and migrated vs lapsed legacy homes", () => {
	it("returns 503 for offline rowless dial, closes live tunnel on owner turn-off, and reconnects after >24h outage with same v2 token", async () => {
		vi.useFakeTimers();
		const T = Math.floor(Date.now() / 1000) + 60;
		vi.setSystemTime(T * 1000);
		try {
			const instanceId = newInstanceId();
			const cred1 = await mintFreeCred(instanceId, { iat: T, ttlSeconds: 86400 });
			const access = await mintAccessCapability(cred1.jwt);
			const dialToken = access.deviceToken as string;

			// Before any listener -> 503 (never 402).
			const offlineBefore = await wsFetch(
				`http://spl.test/session/dial?instance=${instanceId}`,
				dialToken,
			);
			expect(offlineBefore.status).toBe(503);

			// Open listener & live tunnel; explicit owner turn-off closes listener & tunnel ends.
			const home = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, cred1.jwt);
			const incoming = onMessage(home);
			const mobile = await wsOpen(`http://spl.test/session/dial?instance=${instanceId}`, dialToken);
			const tunnelId = parseIncoming(await incoming);
			const homeTunnel = await wsOpen(
				`http://spl.test/tunnel/${tunnelId}?instance=${instanceId}`,
				cred1.jwt,
			);

			const mobileClose = onClose(mobile);
			home.close(1000, "owner_off");
			homeTunnel.close(1000, "owner_off");
			expect(await mobileClose).toBe(1000);

			// Immediate post-turn-off dial gets 503.
			expect(
				(await wsFetch(`http://spl.test/session/dial?instance=${instanceId}`, dialToken)).status,
			).toBe(503);

			// Simulate >24h outage expiry + wake with fresh credential -> same v2 dialToken reconnects!
			const stub = env.INSTANCE.get(env.INSTANCE.idFromName(instanceId));
			vi.setSystemTime((T + 90_000) * 1000);
			expect(await runDurableObjectAlarm(stub)).toBe(true);
			expect(
				(await wsFetch(`http://spl.test/session/dial?instance=${instanceId}`, dialToken)).status,
			).toBe(503);

			const cred2 = await mintFreeCred(instanceId, { iat: T + 90_000, ttlSeconds: 86400 });
			const wokeHome = await wsOpen(
				`http://spl.test/session/listen?instance=${instanceId}`,
				cred2.jwt,
			);
			const wokeIncoming = onMessage(wokeHome);
			const wokeMobile = await wsOpen(
				`http://spl.test/session/dial?instance=${instanceId}`,
				dialToken,
			);
			const wokeTid = parseIncoming(await wokeIncoming);
			const wokeTunnel = await wsOpen(
				`http://spl.test/tunnel/${wokeTid}?instance=${instanceId}`,
				cred2.jwt,
			);
			const msg = onMessage(wokeTunnel);
			wokeMobile.send("reconnected after outage");
			expect(await msg).toBe("reconnected after outage");

			wokeTunnel.close(1000, "done");
			wokeMobile.close(1000, "done");
			wokeHome.close(1000, "done");
		} finally {
			vi.useRealTimers();
		}
	});

	it("qualifies both a migrated home with an expired legacy row (503 -> wake reconnect, no permanent marker) and a genuinely lapsed legacy home (listen 402, dial 503, zero tunnel)", async () => {
		vi.useFakeTimers();
		const T = Math.floor(Date.now() / 1000) + 60;
		vi.setSystemTime(T * 1000);
		try {
			// Part 1: Migrated home with an expired legacy D1 instances row.
			const migrated = await enrollProvenLegacyHome();
			expect(
				(await postEntitlement({ instance_id: migrated.instanceId, entitled_until: T - 3600 }))
					.status,
			).toBe(200);
			const free1 = await mintFreeCred(migrated.instanceId, {
				ca_fp: migrated.caFp,
				iat: T,
				ttlSeconds: 86400,
			});
			const migratedAccess = await mintAccessCapability(free1.jwt, true);
			const migratedDialToken = migratedAccess.deviceToken as string;

			const home1 = await wsOpen(
				`http://spl.test/session/listen?instance=${migrated.instanceId}`,
				free1.jwt,
			);
			const home1Close = onClose(home1);
			const stub = env.INSTANCE.get(env.INSTANCE.idFromName(migrated.instanceId));

			// Free lease and counters expire (>24h sleep) and DO storage is completely wiped (0 keys).
			vi.setSystemTime((T + 86405) * 1000);
			expect(await runDurableObjectAlarm(stub)).toBe(true);
			expect(await home1Close).toBe(4401);
			expect(await runInDurableObject(stub, async (_i, s) => (await s.storage.list()).size)).toBe(
				0,
			);

			// Away phone dials while asleep -> retryable 503 (NEVER terminal 402!).
			const sleepingDial = await wsFetch(
				`http://spl.test/session/dial?instance=${migrated.instanceId}`,
				migratedDialToken,
			);
			expect(sleepingDial.status).toBe(503);

			// Home wakes with fresh free credential -> same away phone reconnects cleanly!
			const free2 = await mintFreeCred(migrated.instanceId, {
				ca_fp: migrated.caFp,
				iat: T + 86405,
				ttlSeconds: 86400,
			});
			const home2 = await wsOpen(
				`http://spl.test/session/listen?instance=${migrated.instanceId}`,
				free2.jwt,
			);
			const inc = onMessage(home2);
			const mobile = await wsOpen(
				`http://spl.test/session/dial?instance=${migrated.instanceId}`,
				migratedDialToken,
			);
			const tid = parseIncoming(await inc);
			const homeTunnel = await wsOpen(
				`http://spl.test/tunnel/${tid}?instance=${migrated.instanceId}`,
				free2.jwt,
			);
			const recv = onMessage(homeTunnel);
			mobile.send("migrated wake ok");
			expect(await recv).toBe("migrated wake ok");
			homeTunnel.close(1000, "done");
			mobile.close(1000, "done");
			home2.close(1000, "done");

			// Part 2: Genuinely lapsed legacy home (no free credential) -> legacy listen 402, dial 503, never opens a tunnel.
			const lapsed = await enrollProvenLegacyHome();
			expect(
				(await postEntitlement({ instance_id: lapsed.instanceId, entitled_until: T - 3600 }))
					.status,
			).toBe(200);
			const lapsedAccess = await mintAccessCapability(lapsed.serviceToken);
			const lapsedListen = await wsFetch(
				`http://spl.test/session/listen?instance=${lapsed.instanceId}`,
				lapsed.serviceToken,
			);
			expect(lapsedListen.status).toBe(402);
			const lapsedDial = await wsFetch(
				`http://spl.test/session/dial?instance=${lapsed.instanceId}`,
				lapsedAccess.deviceToken,
			);
			expect(lapsedDial.status).toBe(503);
			expect(lapsedDial.webSocket).toBeNull();
		} finally {
			vi.useRealTimers();
		}
	});
});

describe("AC-R9: recovery-only 410 on /token/refresh at any age (including Day 61 and Day 91+)", () => {
	it("returns recovery-only 410 for unexpired, Day 61, and Day 91+ authentic v2 tokens on rowless and home-renewed homes, 403 when suspended, 401 on bad sig/kid, and preserves v1 404/401", async () => {
		const now = Math.floor(Date.now() / 1000);
		const rowlessId = newInstanceId();
		const cred = await mintFreeCred(rowlessId);
		const freshV2 = (await mintAccessCapability(cred.jwt)).deviceToken as string;

		// Unexpired rowless v2 -> 410 with no token.
		const rCurrent = await postJson("/token/refresh", { device_token: freshV2 });
		expect(rCurrent.status).toBe(410);
		expect(await rCurrent.json()).toEqual({ error: "renew from home" });

		// Day 61 (expired 1 day, within 30d grace) rowless v2 -> 410.
		const day61V2 = await mintInstanceToken(env.SIGNING_JWK, {
			instance_id: rowlessId,
			issuer: env.ISSUER,
			ttlSeconds: 60 * 86400,
			now: now - 61 * 86400,
		});
		const r61 = await postJson("/token/refresh", { device_token: day61V2.jwt });
		expect(r61.status).toBe(410);
		expect(await r61.json()).toEqual({ error: "renew from home" });

		// Day 91+ (expired 40 days, BEYOND 30d grace) rowless v2 -> 410 (never 401 expired, never mints!).
		const day100V2 = await mintInstanceToken(env.SIGNING_JWK, {
			instance_id: rowlessId,
			issuer: env.ISSUER,
			ttlSeconds: 60 * 86400,
			now: now - 100 * 86400,
		});
		const r100 = await postJson("/token/refresh", { device_token: day100V2.jwt });
		expect(r100.status).toBe(410);
		const r100Body = (await r100.json()) as Record<string, unknown>;
		expect(r100Body).toEqual({ error: "renew from home" });
		expect(r100Body).not.toHaveProperty("device_token");

		// Legacy row with device_renewal_at set + Day 91+ expired v2 -> 410.
		const homeRenewed = await enrollProvenLegacyHome();
		expect((await mintAccessCapability(homeRenewed.serviceToken, true)).status).toBe(200);
		const homeRenewedDay100 = await mintInstanceToken(env.SIGNING_JWK, {
			instance_id: homeRenewed.instanceId,
			issuer: env.ISSUER,
			ttlSeconds: 60 * 86400,
			now: now - 100 * 86400,
		});
		const rLegacyHomeRenewed = await postJson("/token/refresh", {
			device_token: homeRenewedDay100.jwt,
		});
		expect(rLegacyHomeRenewed.status).toBe(410);
		expect(await rLegacyHomeRenewed.json()).toEqual({ error: "renew from home" });

		// Suspended rowless jid at Day 91+ -> 403 (precedence over 410).
		expect((await postSuspension({ instance_id: rowlessId, suspended: true })).status).toBe(200);
		const rSuspended = await postJson("/token/refresh", { device_token: day100V2.jwt });
		expect(rSuspended.status).toBe(403);
		expect((await rSuspended.json()) as Record<string, unknown>).not.toHaveProperty("device_token");

		// Tampered signature on Day 91+ v2 -> 401 bad_signature (never expired, never 410).
		const parts = day100V2.jwt.split(".");
		const tampered = `${parts[0]}.${parts[1]}.${parts[2][0] === "A" ? "B" : "A"}${parts[2].slice(1)}`;
		const rTampered = await postJson("/token/refresh", { device_token: tampered });
		expect(rTampered.status).toBe(401);
		expect(((await rTampered.json()) as { reason: string }).reason).toBe("bad_signature");

		// Removed/unknown kid on Day 91+ v2 -> 401 unknown_kid (never expired, never 410).
		const unknownKidKey = JSON.stringify({
			...(JSON.parse(env.SIGNING_JWK) as Record<string, string>),
			kid: "retired-removed-kid",
		});
		const removedKidV2 = await mintInstanceToken(unknownKidKey, {
			instance_id: rowlessId,
			issuer: env.ISSUER,
			ttlSeconds: 60 * 86400,
			now: now - 100 * 86400,
		});
		const rRemovedKid = await postJson("/token/refresh", { device_token: removedKidV2.jwt });
		expect(rRemovedKid.status).toBe(401);
		expect(((await rRemovedKid.json()) as { reason: string }).reason).toBe("unknown_kid");

		// Negative twins: rowless v1 -> 404; legacy non-home-renewed v1 past 30d grace -> 401 expired.
		const rowlessV1 = await mintDeviceToken(env.SIGNING_JWK, {
			instance_id: newInstanceId(),
			device_id: crypto.randomUUID(),
			device_fp: DEFAULT_TEST_FP,
			issuer: env.ISSUER,
			ttlSeconds: 60 * 86400,
		});
		expect((await postJson("/token/refresh", { device_token: rowlessV1.jwt })).status).toBe(404);

		const legacyPlain = await enrollProvenLegacyHome();
		const legacyPlainV1Expired = await mintDeviceToken(env.SIGNING_JWK, {
			instance_id: legacyPlain.instanceId,
			device_id: crypto.randomUUID(),
			device_fp: DEFAULT_TEST_FP,
			issuer: env.ISSUER,
			ttlSeconds: 60 * 86400,
			now: now - 100 * 86400,
		});
		const rLegacyV1Exp = await postJson("/token/refresh", {
			device_token: legacyPlainV1Expired.jwt,
		});
		expect(rLegacyV1Exp.status).toBe(401);
		expect(((await rLegacyV1Exp.json()) as { reason: string }).reason).toBe("expired");
	});
});

describe("AC-R10: legacy Scout coexistence, sign-in closure isolation (closeUnentitled + real handlePurge), and legacy fallback", () => {
	it("runs legacy entitled Scout with pop/supersession alongside a free home, spares active free home across closeUnentitled and real /internal/deletion/purge, and keeps handlePurge from clearing revoked_instances", async () => {
		const now = Math.floor(Date.now() / 1000);
		// 1. Legacy entitled Scout running alongside a rowless free home.
		const scout = await enrollProvenLegacyHome();
		expect(
			(await postEntitlement({ instance_id: scout.instanceId, entitled_until: now + 3600 })).status,
		).toBe(200);
		const scoutAccess = await mintAccessCapability(scout.serviceToken);
		const scoutHome = await wsOpen(
			`http://spl.test/session/listen?instance=${scout.instanceId}`,
			scout.serviceToken,
		);
		const scoutInc = onMessage(scoutHome);
		const scoutMobile = await wsOpen(
			`http://spl.test/session/dial?instance=${scout.instanceId}`,
			scoutAccess.deviceToken,
		);
		const scoutTid = parseIncoming(await scoutInc);
		const scoutTunnel = await wsOpen(
			`http://spl.test/tunnel/${scoutTid}?instance=${scout.instanceId}`,
			scout.serviceToken,
		);
		const scoutRecv = onMessage(scoutTunnel);
		scoutMobile.send("scout still works");
		expect(await scoutRecv).toBe("scout still works");

		// Legacy newest-jti supersession still rejects an older proven token.
		const proof2 = await mintEnrollProof({
			caPrivateKey: scout.ca.privateKey,
			instanceId: scout.instanceId,
			audience: "spl.test",
			now: now + 5,
		});
		const rotatedRes = await postJson("/enroll/home", {
			instance_id: scout.instanceId,
			ca_pubkey: scout.ca.pubPem,
			proof: proof2,
		});
		expect(rotatedRes.status).toBe(200);
		expect(
			(
				await wsFetch(
					`http://spl.test/session/listen?instance=${scout.instanceId}`,
					scout.serviceToken,
				)
			).status,
		).toBe(401);

		scoutTunnel.close(1000, "done");
		scoutMobile.close(1000, "done");
		scoutHome.close(1000, "done");

		// 2. Migrated home (has legacy D1 row + active free listener/tunnel) survives BOTH closeUnentitled AND real handlePurge!
		const migrated = await enrollProvenLegacyHome();
		expect(
			(await postEntitlement({ instance_id: migrated.instanceId, entitled_until: now + 3600 }))
				.status,
		).toBe(200);
		const migratedFree = await mintFreeCred(migrated.instanceId, { ca_fp: migrated.caFp });
		const migratedAccess = await mintAccessCapability(migratedFree.jwt, true);
		const migHome = await wsOpen(
			`http://spl.test/session/listen?instance=${migrated.instanceId}`,
			migratedFree.jwt,
		);
		const migInc = onMessage(migHome);
		const migMobile = await wsOpen(
			`http://spl.test/session/dial?instance=${migrated.instanceId}`,
			migratedAccess.deviceToken,
		);
		const migTid = parseIncoming(await migInc);
		const migTunnel = await wsOpen(
			`http://spl.test/tunnel/${migTid}?instance=${migrated.instanceId}`,
			migratedFree.jwt,
		);

		// Sign-in closure step 1: 72h hold pushes entitled_until: 0 (triggers closeUnentitled).
		expect(
			(await postEntitlement({ instance_id: migrated.instanceId, entitled_until: 0 })).status,
		).toBe(200);

		// Sign-in closure step 2: real POST /internal/deletion/purge deletes legacy instances row.
		const suspendedLegacy = await enrollProvenLegacyHome();
		expect(
			(await postSuspension({ instance_id: suspendedLegacy.instanceId, suspended: true })).status,
		).toBe(200);
		const purgeBody = await buildSignedPurgeSubmit([
			migrated.instanceId,
			suspendedLegacy.instanceId,
		]);
		const purgeRes = await SELF.fetch("https://relay.internal/internal/deletion/purge", {
			method: "POST",
			headers: {
				Authorization: `Bearer ${env.PURGE_SECRET}`,
				"content-type": "application/json",
			},
			body: JSON.stringify(purgeBody),
		});
		expect(purgeRes.status).toBe(200);
		expect(await countTableRows("instances", migrated.instanceId)).toBe(0);
		expect(await countTableRows("instances", suspendedLegacy.instanceId)).toBe(0);
		// Operator suspension in revoked_instances MUST survive owner purge!
		expect(await countTableRows("revoked_instances", suspendedLegacy.instanceId)).toBe(1);

		// Migrated home's live free tunnel is STILL open and forwarding, and post-purge /token/refresh returns 410!
		const postPurgeMsg = onMessage(migTunnel);
		migMobile.send("alive after sign-in purge");
		expect(await postPurgeMsg).toBe("alive after sign-in purge");
		expect(
			(await postJson("/token/refresh", { device_token: migratedAccess.deviceToken })).status,
		).toBe(410);

		migTunnel.close(1000, "done");
		migMobile.close(1000, "done");
		migHome.close(1000, "done");

		// 3. Legacy-only home (no active free_lease) STILL closes with 4402 on closeUnentitled.
		const legacyOnly = await enrollProvenLegacyHome();
		expect(
			(await postEntitlement({ instance_id: legacyOnly.instanceId, entitled_until: now + 3600 }))
				.status,
		).toBe(200);
		const legacyListen = await wsOpen(
			`http://spl.test/session/listen?instance=${legacyOnly.instanceId}`,
			legacyOnly.serviceToken,
		);
		const legacyClose = onClose(legacyListen);
		expect(
			(await postEntitlement({ instance_id: legacyOnly.instanceId, entitled_until: 0 })).status,
		).toBe(200);
		expect(await legacyClose).toBe(4402);

		// 4. Fallback from free back to legacy clears free_lease so earlier free expiry never closes the legacy listener.
		vi.useFakeTimers();
		const T = Math.floor(Date.now() / 1000) + 60;
		vi.setSystemTime(T * 1000);
		try {
			const fallback = await enrollProvenLegacyHome();
			expect(
				(await postEntitlement({ instance_id: fallback.instanceId, entitled_until: T + 86400 * 5 }))
					.status,
			).toBe(200);
			const freeTemp = await mintFreeCred(fallback.instanceId, {
				ca_fp: fallback.caFp,
				iat: T,
				ttlSeconds: 120,
			});
			const freeListen = await wsOpen(
				`http://spl.test/session/listen?instance=${fallback.instanceId}`,
				freeTemp.jwt,
			);
			const freeListenClose = onClose(freeListen);
			const backToLegacy = await wsOpen(
				`http://spl.test/session/listen?instance=${fallback.instanceId}`,
				fallback.serviceToken,
			);
			expect(await freeListenClose).toBe(1000);

			let legacyClosed = false;
			backToLegacy.addEventListener("close", () => {
				legacyClosed = true;
			});

			// Open a live legacy tunnel and confirm a stray free /tunnel/<id> call with no free_lease returns 401 without closing the legacy tunnel!
			const fbAccess = await mintAccessCapability(fallback.serviceToken);
			const fbInc = onMessage(backToLegacy);
			const fbMobile = await wsOpen(
				`http://spl.test/session/dial?instance=${fallback.instanceId}`,
				fbAccess.deviceToken,
			);
			const fbTid = parseIncoming(await fbInc);
			const fbTunnel = await wsOpen(
				`http://spl.test/tunnel/${fbTid}?instance=${fallback.instanceId}`,
				fallback.serviceToken,
			);
			expect(
				(
					await wsFetch(
						`http://spl.test/tunnel/${fbTid}?instance=${fallback.instanceId}`,
						freeTemp.jwt,
					)
				).status,
			).toBe(401);
			const fbPing = onMessage(fbTunnel);
			fbMobile.send("legacy tunnel survived stray free attach");
			expect(await fbPing).toBe("legacy tunnel survived stray free attach");

			const fbStub = env.INSTANCE.get(env.INSTANCE.idFromName(fallback.instanceId));
			vi.setSystemTime((freeTemp.exp + 1) * 1000);
			await runDurableObjectAlarm(fbStub);
			expect(legacyClosed).toBe(false);
			fbTunnel.close(1000, "done");
			fbMobile.close(1000, "done");
			backToLegacy.close(1000, "done");
		} finally {
			vi.useRealTimers();
		}
	});
});

describe("AC-R11 (enforcement off) & AC-Log-Hygiene", () => {
	it("counts past allow.conns and allow.bytes without refusing (bidirectional binary + multi-byte UTF-8) and logs zero identifiers or payloads", async () => {
		const instanceId = newInstanceId();
		const cred = await mintFreeCred(instanceId, {
			allow: { v: 1, conns: 2, bytes: 100 },
		});
		const access = await mintAccessCapability(cred.jwt);
		const dialToken = access.deviceToken as string;
		const rk = rkFor(`log-hygiene-${instanceId}`);
		const payloadCanary = "secret-payload-canary-émoji-🚀";

		const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
		const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
		const errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
		const infoSpy = vi.spyOn(console, "info").mockImplementation(() => {});

		try {
			// Trigger one genuine logged rejection so the log spy cannot pass vacuously.
			const tooLong = await mintFreeCred(instanceId, { ttlSeconds: 86401 });
			expect(
				(await wsFetch(`http://spl.test/session/listen?instance=${instanceId}`, tooLong.jwt))
					.status,
			).toBe(401);

			const home = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, cred.jwt);

			// Open 3 concurrent tunnels when allow.conns = 2 -> all 3 admitted because enforcement is off!
			const tunnels: Array<{ mobile: WebSocket; home: WebSocket }> = [];
			for (let i = 0; i < 3; i++) {
				const inc = onMessage(home);
				const mob = await wsOpen(`http://spl.test/session/dial?instance=${instanceId}`, dialToken);
				const tid = parseIncoming(await inc);
				const ht = await wsOpen(`http://spl.test/tunnel/${tid}?instance=${instanceId}`, cred.jwt);
				tunnels.push({ mobile: mob, home: ht });
			}

			// Forward > 100 bytes across both directions (binary ArrayBuffer + multi-byte UTF-8 string).
			const binBytes = new Uint8Array(120).fill(0x5a);
			const binRecv = onMessage(tunnels[0].home);
			tunnels[0].mobile.send(binBytes.buffer);
			expect((await binRecv) instanceof ArrayBuffer).toBe(true);

			const utf8Recv = onMessage(tunnels[0].mobile);
			tunnels[0].home.send(payloadCanary);
			expect(await utf8Recv).toBe(payloadCanary);
			const utf8ByteLen = new TextEncoder().encode(payloadCanary).byteLength;

			// Close tunnels to flush final byte checkpoint.
			for (const t of tunnels) {
				const c1 = onClose(t.mobile);
				t.home.close(1000, "done");
				await c1;
			}
			home.close(1000, "done");

			// Also exercise pair-window + suspension log path.
			const pw = await pairOpen("/session/pair-window", { rk, token: cred.jwt });
			const pwClose = onClose(pw);
			expect((await postSuspension({ instance_id: instanceId, suspended: true })).status).toBe(200);
			await pwClose;
			expect(
				(await wsFetch(`http://spl.test/session/listen?instance=${instanceId}`, cred.jwt)).status,
			).toBe(403);

			// Re-verify counters on a fresh unsuspended instance (suspension cleared the previous DO).
			const inst2 = newInstanceId();
			const cred2 = await mintFreeCred(inst2, { allow: { v: 1, conns: 2, bytes: 100 } });
			const acc2 = await mintAccessCapability(cred2.jwt);
			const home2 = await wsOpen(`http://spl.test/session/listen?instance=${inst2}`, cred2.jwt);
			const pairs2: Array<{ m: WebSocket; h: WebSocket }> = [];
			for (let i = 0; i < 3; i++) {
				const inc = onMessage(home2);
				const m = await wsOpen(`http://spl.test/session/dial?instance=${inst2}`, acc2.deviceToken);
				const tid = parseIncoming(await inc);
				const h = await wsOpen(`http://spl.test/tunnel/${tid}?instance=${inst2}`, cred2.jwt);
				pairs2.push({ m, h });
			}
			const rBin = onMessage(pairs2[0].h);
			pairs2[0].m.send(binBytes.buffer);
			await rBin;
			const rStr = onMessage(pairs2[0].m);
			pairs2[0].h.send(payloadCanary);
			await rStr;
			for (const p of pairs2) {
				const c = onClose(p.m);
				p.h.close(1000, "done");
				await c;
			}
			// Wait a tick for async webSocketClose flush.
			await sleep(30);
			const stub2 = env.INSTANCE.get(env.INSTANCE.idFromName(inst2));
			const counter = await runInDurableObject(stub2, async (_inst, state) =>
				state.storage.get<FreeCounter>(freeCounterKey(cred2.jti)),
			);
			expect(counter?.peak_conns).toBe(3);
			expect(counter?.bytes_forwarded).toBe(120 + utf8ByteLen);
			home2.close(1000, "done");

			const allLogs = [
				...logSpy.mock.calls,
				...warnSpy.mock.calls,
				...errorSpy.mock.calls,
				...infoSpy.mock.calls,
			]
				.map((args) => args.map(String).join(" "))
				.join("\n");

			// Non-empty guard: fixed-enum events actually fired.
			expect(allLogs).toContain('"reason":"too_long_lived"');
			expect(allLogs).toContain('"reason":"revoked"');
			// Zero identifiers, tokens, RK, fingerprints, or payloads leaked.
			for (const forbidden of [
				instanceId,
				inst2,
				cred.jti,
				cred2.jti,
				DEFAULT_TEST_FP,
				cred.jwt,
				dialToken,
				rk,
				payloadCanary,
			]) {
				expect(allLogs).not.toContain(forbidden);
			}
		} finally {
			logSpy.mockRestore();
			warnSpy.mockRestore();
			errorSpy.mockRestore();
			infoSpy.mockRestore();
		}
	});
});
