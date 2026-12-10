// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// Allowance-enforcement integration tests (SPL_ALLOWANCE_ENFORCED="true"):
// concurrency cap (429 + Retry-After + drop on close + concurrent unpaired
// dials), exact bidirectional byte cap across simulated hibernation (1008
// without forwarding over-cap frame), drainPending byte-cap enforcement, and
// log hygiene.

import { SELF, env, runInDurableObject } from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import type { Env } from "../src/env";
import { type FreeCounter, type FreeLease, freeCounterKey } from "../src/instance-do";
import { DEFAULT_TEST_FP, mintReachJwt } from "../test/reach-fixture";
import { applyRelayD1Migrations } from "./apply-migrations";

interface EnforcedTestEnv extends Env {
	SIGNING_JWK: string;
	JWKS_PUBLIC: string;
	REACH_ISSUER_JWKS: string;
	TEST_REACH_SIGNING_JWK_1: string;
	GRANT_SECRET: string;
	ENTITLEMENT_REQUIRED: string;
	PRESENCE_HOLD_ENABLED: string;
	SPL_ALLOWANCE_ENFORCED: string;
}

const testEnv = env as unknown as EnforcedTestEnv;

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

async function mintFreeCred(instanceId: string, allow: { v: 1; conns: number; bytes: number }) {
	return mintReachJwt(testEnv.TEST_REACH_SIGNING_JWK_1, {
		instance_id: instanceId,
		aud: env.ISSUER,
		ca_fp: DEFAULT_TEST_FP,
		ttlSeconds: 3600,
		allow,
	});
}

async function mintAccess(credJwt: string): Promise<string> {
	const res = await SELF.fetch("http://spl.test/token/access", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ service_token: credJwt }),
	});
	expect(res.status).toBe(200);
	const body = (await res.json()) as { device_token: string };
	return body.device_token;
}

function wsFetch(url: string, token: string): Promise<Response> {
	return SELF.fetch(url, {
		headers: { Upgrade: "websocket", Authorization: `Bearer ${token}` },
	});
}

async function wsOpen(url: string, token: string): Promise<WebSocket> {
	const res = await wsFetch(url, token);
	if (!res.webSocket) {
		throw new Error(`no webSocket: status=${res.status} body=${await res.text()}`);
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
	const parsed = JSON.parse(String(signal)) as { type: string; tunnel_id: string };
	expect(parsed.type).toBe("incoming");
	return parsed.tunnel_id;
}

async function sleep(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

describe("AC-R11: SPL_ALLOWANCE_ENFORCED=true concurrency and byte limits", () => {
	it("enforces allow.conns across concurrent unpaired and paired tunnels with 429 + Retry-After, and drops current concurrency immediately on close", async () => {
		const instanceId = newInstanceId();
		const cred = await mintFreeCred(instanceId, { v: 1, conns: 2, bytes: 10_000 });
		const dialToken = await mintAccess(cred.jwt);

		const home = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, cred.jwt);

		// Dial #1 and #2 concurrently BEFORE home attaches either -> both admitted, #3 refused 429!
		const inc1 = onMessage(home);
		const m1 = await wsOpen(`http://spl.test/session/dial?instance=${instanceId}`, dialToken);
		const tid1 = parseIncoming(await inc1);

		const inc2 = onMessage(home);
		const m2 = await wsOpen(`http://spl.test/session/dial?instance=${instanceId}`, dialToken);
		const tid2 = parseIncoming(await inc2);

		const refusedUnpaired = await wsFetch(
			`http://spl.test/session/dial?instance=${instanceId}`,
			dialToken,
		);
		expect(refusedUnpaired.status).toBe(429);
		expect(refusedUnpaired.headers.get("retry-after")).toBe("5");

		// Home attaches both admitted tunnels cleanly (no double-counting).
		const h1 = await wsOpen(`http://spl.test/tunnel/${tid1}?instance=${instanceId}`, cred.jwt);
		const h2 = await wsOpen(`http://spl.test/tunnel/${tid2}?instance=${instanceId}`, cred.jwt);

		// 3rd dial while 2 paired tunnels are active -> 429.
		const refusedPaired = await wsFetch(
			`http://spl.test/session/dial?instance=${instanceId}`,
			dialToken,
		);
		expect(refusedPaired.status).toBe(429);

		// Close tunnel #1 -> current concurrency drops to 1 and 3rd dial immediately succeeds!
		const m1Close = onClose(m1);
		h1.close(1000, "release_slot");
		await m1Close;
		await sleep(20);

		const inc3 = onMessage(home);
		const m3 = await wsOpen(`http://spl.test/session/dial?instance=${instanceId}`, dialToken);
		const tid3 = parseIncoming(await inc3);
		const h3 = await wsOpen(`http://spl.test/tunnel/${tid3}?instance=${instanceId}`, cred.jwt);

		const stub = env.INSTANCE.get(env.INSTANCE.idFromName(instanceId));
		const counter = await runInDurableObject(stub, async (_i, s) =>
			s.storage.get<FreeCounter>(freeCounterKey(cred.jti)),
		);
		expect(counter?.peak_conns).toBe(2);

		h2.close(1000, "done");
		m2.close(1000, "done");
		h3.close(1000, "done");
		m3.close(1000, "done");
		home.close(1000, "done");
	});

	it("enforces exact bidirectional allow.bytes across simulated hibernation (1008 without forwarding over-cap byte) and logs fixed-enum allowance_exceeded with zero leaks", async () => {
		const instanceId = newInstanceId();
		const cred = await mintFreeCred(instanceId, { v: 1, conns: 4, bytes: 100 });
		const dialToken = await mintAccess(cred.jwt);

		const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
		try {
			const home = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, cred.jwt);
			const inc = onMessage(home);
			const mobile = await wsOpen(`http://spl.test/session/dial?instance=${instanceId}`, dialToken);
			const tid = parseIncoming(await inc);
			const homeTunnel = await wsOpen(
				`http://spl.test/tunnel/${tid}?instance=${instanceId}`,
				cred.jwt,
			);

			// 60 binary bytes mobile -> home (>= 50B checkpoint -> persisted in DO storage).
			const chunk1 = new Uint8Array(60).fill(0x41);
			const recv1 = onMessage(homeTunnel);
			mobile.send(chunk1.buffer);
			expect((await recv1) instanceof ArrayBuffer).toBe(true);

			// Simulate DO hibernation by clearing in-memory lease/counter caches mid-tunnel!
			const stub = env.INSTANCE.get(env.INSTANCE.idFromName(instanceId));
			await runInDurableObject(stub, (inst) => {
				const inspect = inst as unknown as CounterInspectable;
				inspect.freeLeaseCache = undefined;
				inspect.counterBuffers.clear();
			});

			// 40 UTF-8 bytes home -> mobile (10 x 4-byte emoji = 40 bytes; total = EXACTLY 100 bytes -> MUST forward!).
			const exact40 = "🚀".repeat(10);
			expect(new TextEncoder().encode(exact40).byteLength).toBe(40);
			const recv2 = onMessage(mobile);
			homeTunnel.send(exact40);
			expect(await recv2).toBe(exact40);

			// Next 1 byte pushes total to 101 > 100 -> MUST close both peers 1008 WITHOUT forwarding!
			let receivedOverCap = false;
			homeTunnel.addEventListener("message", () => {
				receivedOverCap = true;
			});
			const homeClose = onClose(homeTunnel);
			const mobileClose = onClose(mobile);
			mobile.send("X");

			expect(await homeClose).toBe(1008);
			expect(await mobileClose).toBe(1008);
			expect(receivedOverCap).toBe(false);

			const counter = await runInDurableObject(stub, async (_i, s) =>
				s.storage.get<FreeCounter>(freeCounterKey(cred.jti)),
			);
			expect(counter?.bytes_forwarded).toBe(100);

			const logged = logSpy.mock.calls.map((args) => args.map(String).join(" ")).join("\n");
			expect(logged).toContain('"event":"allowance_exceeded"');
			expect(logged).toContain('"reason":"bytes_limit"');
			expect(logged).not.toContain(instanceId);
			expect(logged).not.toContain(cred.jti);
			expect(logged).not.toContain(exact40);

			home.close(1000, "done");
		} finally {
			logSpy.mockRestore();
		}
	});

	it("enforces allow.bytes on buffered pending frames before drainPending without returning 500", async () => {
		const instanceId = newInstanceId();
		const cred = await mintFreeCred(instanceId, { v: 1, conns: 4, bytes: 50 });
		const dialToken = await mintAccess(cred.jwt);

		const home = await wsOpen(`http://spl.test/session/listen?instance=${instanceId}`, cred.jwt);
		const inc = onMessage(home);
		const mobile = await wsOpen(`http://spl.test/session/dial?instance=${instanceId}`, dialToken);
		const tid = parseIncoming(await inc);

		// Mobile buffers 60 bytes BEFORE home attaches.
		mobile.send(new Uint8Array(60).fill(0x2a).buffer);
		await sleep(30);

		const mobileClose = onClose(mobile);
		const attachRes = await wsFetch(
			`http://spl.test/tunnel/${tid}?instance=${instanceId}`,
			cred.jwt,
		);
		expect(attachRes.status).toBe(429);
		expect(await mobileClose).toBe(1008);

		const stub = env.INSTANCE.get(env.INSTANCE.idFromName(instanceId));
		const counter = await runInDurableObject(stub, async (_i, s) =>
			s.storage.get<FreeCounter>(freeCounterKey(cred.jti)),
		);
		expect(counter?.bytes_forwarded).toBe(0);
		home.close(1000, "done");
	});
});
