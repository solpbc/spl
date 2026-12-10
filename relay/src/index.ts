// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// Entry point for the spl-relay Worker.
//
// Routes:
//   GET  /robots.txt                — disallow-all (machine endpoint)
//   GET  /.well-known/jwks.json     — transparency mirror of env.JWKS_PUBLIC
//   POST /enroll/home               — mint service token, store CA pubkey
//   POST /enroll/device             — verify home attestation, mint device token
//   POST /admin/entitlement         — grant/revoke paid-tier session access
//   POST /admin/suspension          — suspend/unsuspend an instance (rowless-safe)
//   GET  /admin/suspension/<id>     — operator inspection: single instance suspension
//   GET  /admin/instances           — operator inspection: list rendezvous metadata
//   GET  /admin/instances/<id>      — operator inspection: single instance metadata
//   POST /internal/deletion/purge         — owner-purge v1 relay submit/retry
//   POST /internal/deletion/purge/confirm — owner-purge v1 relay confirmation
//   GET  /internal/deletion/purge/ready   — owner-purge v1 relay readiness probe
//   POST /token/refresh             — re-issue a device token from a current/recently-expired one
//   GET  /session/listen?instance=  — home holds this open indefinitely
//   GET  /session/dial?instance=    — mobile opens, becomes tunnel WS on pair
//   GET  /session/pair-window       — home opens RK-addressed pairing window
//   GET  /session/pair-dial         — RK-addressed pair dial, becomes tunnel WS
//   GET  /tunnel/<id>?instance=     — home opens per `incoming` signal
//   GET  /tunnel/<id>               — pairing tunnel attach when Sec-Pair-Key is present
//
// Blind-by-construction invariant: the Worker NEVER reads, parses, stores,
// or forwards the payload of a relayed frame. The DO holds ArrayBuffers;
// it does not inspect them. See AGENTS.md §3.

import { handleTokenAccess } from "./access";
import { handleEnrollDevice, handleEnrollHome } from "./enroll";
import { handleListInstances, handleSetEntitlement, handleShowInstance } from "./entitlement";
import type { Env } from "./env";
import { unauthorizedResponse } from "./instance-do";
import { log } from "./logging";
import {
	handlePurge,
	handlePurgeConfirm,
	handlePurgeReadiness,
	purgeExpiredOperations,
} from "./purge";
import { handleTokenRefresh } from "./refresh";
import { handleSetSuspension, handleShowSuspension } from "./suspension";

export { InstanceDO } from "./instance-do";

const ROBOTS = `# Machine endpoint. There is no human reader to serve and nothing to rank.

User-agent: *
Disallow: /
`;

async function routeRequest(request: Request, env: Env): Promise<Response> {
	const url = new URL(request.url);

	if (request.method === "GET" && url.pathname === "/.well-known/jwks.json") {
		return jwksResponse(env);
	}

	if (request.method === "POST" && url.pathname === "/enroll/home") {
		return handleEnrollHome(request, env);
	}
	if (request.method === "POST" && url.pathname === "/enroll/device") {
		return handleEnrollDevice(request, env);
	}
	if (request.method === "POST" && url.pathname === "/admin/entitlement") {
		return handleSetEntitlement(request, env);
	}
	if (request.method === "POST" && url.pathname === "/admin/suspension") {
		return handleSetSuspension(request, env);
	}
	if (request.method === "GET" && url.pathname.startsWith("/admin/suspension/")) {
		return handleShowSuspension(request, env, url.pathname.slice("/admin/suspension/".length));
	}
	if (request.method === "GET" && url.pathname === "/admin/instances") {
		return handleListInstances(request, env);
	}
	if (request.method === "GET" && url.pathname.startsWith("/admin/instances/")) {
		return handleShowInstance(request, env, url.pathname.slice("/admin/instances/".length));
	}
	if (url.pathname === "/internal/deletion/purge/ready") {
		return handlePurgeReadiness(request, env);
	}
	if (request.method === "POST" && url.pathname === "/internal/deletion/purge") {
		return handlePurge(request, env);
	}
	if (request.method === "POST" && url.pathname === "/internal/deletion/purge/confirm") {
		return handlePurgeConfirm(request, env);
	}
	if (request.method === "POST" && url.pathname === "/token/access") {
		return handleTokenAccess(request, env);
	}
	if (request.method === "POST" && url.pathname === "/token/refresh") {
		return handleTokenRefresh(request, env);
	}

	const rk = extractRk(request);
	const isPairingPath =
		url.pathname === "/session/pair-window" ||
		url.pathname === "/session/pair-dial" ||
		(url.pathname.startsWith("/tunnel/") && request.headers.has("sec-pair-key"));
	if (isPairingPath) {
		if (!rk) return unauthorizedResponse();
		const doId = env.INSTANCE.idFromName(rk);
		const stub = env.INSTANCE.get(doId);
		return stub.fetch(request);
	}

	// Session surfaces are routed to the Durable Object for the named
	// instance. The DO itself does auth (JWT verify) — doing it here too
	// would just mean double-parsing the same token on every hop.
	if (
		url.pathname === "/session/listen" ||
		url.pathname === "/session/dial" ||
		url.pathname.startsWith("/tunnel/")
	) {
		const instanceId = url.searchParams.get("instance");
		if (!instanceId) {
			return new Response("instance param required", { status: 400 });
		}
		const doId = env.INSTANCE.idFromName(instanceId);
		const stub = env.INSTANCE.get(doId);
		return stub.fetch(request);
	}

	if (request.method === "GET" && url.pathname === "/") {
		return new Response("spl-relay\n", {
			status: 200,
			headers: { "content-type": "text/plain; charset=utf-8" },
		});
	}

	if (request.method === "GET" && url.pathname === "/robots.txt") {
		return new Response(ROBOTS, {
			status: 200,
			headers: { "content-type": "text/plain; charset=utf-8" },
		});
	}

	return new Response("not found", { status: 404 });
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		const isHead = request.method === "HEAD";
		const response = await routeRequest(
			isHead ? new Request(request, { method: "GET" }) : request,
			env,
		);
		if (isHead) {
			return new Response(null, {
				status: response.status,
				statusText: response.statusText,
				headers: response.headers,
			});
		}
		return response;
	},

	async scheduled(
		_controller: ScheduledController,
		env: Env,
		_ctx: ExecutionContext,
	): Promise<void> {
		try {
			await purgeExpiredOperations(env);
		} catch {
			log({ event: "internal_error", reason: "owner_purge_database_error" });
			throw new Error("purge expiry sweep failed");
		}
	},
} satisfies ExportedHandler<Env>;

function jwksResponse(env: Env): Response {
	const raw = env.JWKS_PUBLIC;
	if (!raw) {
		// Without a JWKS the relay cannot validate any token. We return 503
		// (not 404) because the endpoint exists by contract — the relay is
		// just not currently provisioned.
		return new Response(JSON.stringify({ keys: [] }), {
			status: 503,
			headers: jwksHeaders(),
		});
	}
	// Pass through verbatim — see ../proto/tokens.md §JWKS publication. We
	// do NOT parse-and-re-emit; that would risk dropping fields a future
	// Worker version added to the envelope.
	return new Response(raw, {
		status: 200,
		headers: jwksHeaders(),
	});
}

function jwksHeaders(): HeadersInit {
	return {
		"content-type": "application/jwk-set+json",
		// 5 minutes — short enough to propagate rotations quickly, long
		// enough to bound load on the Worker. Matches the publication
		// contract documented in ../proto/tokens.md.
		"cache-control": "public, max-age=300",
	};
}

function extractRk(request: Request): string | null {
	const rk = request.headers.get("sec-pair-key")?.trim();
	if (!rk || !/^[0-9a-fA-F]{32}$/.test(rk)) return null;
	return rk.toLowerCase();
}
