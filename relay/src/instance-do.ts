// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// InstanceDO — one Durable Object per home solstone instance (and reused per
// ephemeral RK for pairing windows).
//
// Holds the listen WS open. On each incoming dial, mints a tunnel_id,
// signals the home, pairs the two tunnel WSes, and forwards opaque bytes
// between them until close. Never reads or reasons about payload; never
// stores payload bytes.
//
// Free-path credentials (iss = "services.solstone.app") store only ephemeral
// lease metadata and per-issuance counters in DO storage, bounded by token
// expiry and cleared via DO alarm + deleteAll() with zero further traffic.
//
// See proto/session.md for the WebSocket dance contract and cardinality
// invariants. See AGENTS.md §3 for the blind-by-construction invariant.

import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env";
import { type CloseReason, type Direction, type LogFields, log } from "./logging";
import { isInstanceRevoked, suspendedResponse } from "./suspension";
import {
	type ReachAllowance,
	isFreeReachConfigured,
	verifyHomeCredential,
	verifyToken,
} from "./tokens";

type AuthMode = "legacy" | "free";

interface Attachment {
	role: "listen" | "pair_window" | "tunnel_home" | "tunnel_mobile";
	tunnel_id?: string;
	instance_id: string;
	auth_mode?: AuthMode;
	listener_generation?: number;
	// Pair-window consumption flag; unrelated to recoverable held-dial ownership.
	signaled?: boolean;
	// Present only on recoverable held mobile attachments.
	paired?: boolean;
	// An errored, replaced, or closed socket remains tag-visible until its close
	// handshake ends, but must never be offered or trigger late storage writes.
	retired?: boolean;
	last_offered_generation?: number;
	// Present on RK-DO pair_window and pairing tunnel attachments.
	window_exp_ms?: number;
	pair_do_id?: string;
}

export interface FreeLease {
	jti: string;
	iat: number;
	exp: number;
	ca_fp: string;
	allow: ReachAllowance;
}

export interface FreeCounter {
	jti: string;
	exp: number;
	bytes_forwarded: number;
	peak_conns: number;
}

interface PairWindowMeta {
	instance_id: string;
	auth_mode: AuthMode;
	window_exp_ms: number;
	pair_do_id: string;
}

interface CounterBuffer {
	jti: string;
	exp: number;
	bytes: number;
	peakConns: number;
	dirtyBytes: number;
	persistedPeakConns: number;
	flushThreshold: number;
}

// Pending-buffer cap per tunnel, per peer direction. Bounds memory under a
// misbehaving peer that sends before the other side has attached. See
// proto/session.md §"pending buffer". 16 MiB is generous — a healthy client
// buffers ≤2 KiB (TLS ClientHello).
const PENDING_BUFFER_CAP_BYTES = 16 * 1024 * 1024;

// Byte-checkpoint ceiling in DO RAM before flushing to DO SQLite. Keeps steady
// traffic well inside included write quotas without per-frame SQLite writes.
const COUNTER_CHECKPOINT_MAX_BYTES = 1024 * 1024;

// Upper bound on retained inactive unexpired per-issuance counters per DO.
const MAX_RETAINED_COUNTERS = 16;

// CF default close code for message-too-big. Proto/session.md §pending buffer
// specifies 1009 on overflow.
const CLOSE_CODE_MESSAGE_TOO_BIG = 1009;

// 1000 is the normal-closure code for peer-driven close propagation.
const CLOSE_CODE_NORMAL = 1000;

// 1008 is policy violation (non-terminal) when enforced byte allowance is hit.
const CLOSE_CODE_POLICY_VIOLATION = 1008;

// 4401 is the unauthorized-close code per proto/tokens.md §validation.
const CLOSE_CODE_UNAUTHORIZED = 4401;

// 4402 is the not-entitled-close code for the opt-in session gate.
const CLOSE_CODE_NOT_ENTITLED = 4402;

const CLOSE_CODE_TRY_AGAIN_LATER = 1013;
const CLOSE_CODE_INTERNAL_ERROR = 1011;

const ATTACH_LEASE_MS = 20 * 1000;
const LISTENER_GENERATION_KEY = "listener_generation";
const FREE_LEASE_KEY = "free_lease";
const FREE_COUNTER_PREFIX = "free_counter:";
const PAIR_WINDOWS_KEY = "pair_windows";
const PAIR_WINDOW_META_KEY = "pair_window_meta";

const PAIR_DIAL_FAILED_LIMIT = 50;
const PAIR_WINDOW_TTL_MS = 7 * 60 * 1000;

const UTF8_ENCODER = new TextEncoder();

type TunnelCloseReason =
	| CloseReason
	| "pending_buffer_overflow"
	| "allowance_exceeded"
	| "credential_expired";

export class InstanceDO extends DurableObject<Env> {
	// Buffers keyed by WS-tag destination (e.g., `tunnel_home:<id>`).
	private pending: Map<string, PendingBuffer> = new Map();
	private attachLeases: Map<string, ReturnType<typeof setTimeout>> = new Map();
	private failedDials = 0;

	// Coalesced in-memory cache for free-path lease and counters.
	private freeLeaseCache: FreeLease | null | undefined = undefined;
	private freeLeaseLoad: Promise<FreeLease | null> | null = null;
	private counterBuffers: Map<string, CounterBuffer> = new Map();
	private counterLoads: Map<string, Promise<CounterBuffer | null>> = new Map();
	private revocationEpoch = 0;

	override async fetch(request: Request): Promise<Response> {
		const url = new URL(request.url);
		const path = url.pathname;
		if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
			return new Response("websocket upgrade required", { status: 426 });
		}

		if (path === "/session/pair-window") {
			return this.handlePairWindow(request, url);
		}
		if (path === "/session/pair-dial") {
			return this.handlePairDial();
		}
		if (path.startsWith("/tunnel/") && request.headers.has("sec-pair-key")) {
			const tunnelId = path.slice("/tunnel/".length);
			if (!tunnelId) return new Response("tunnel_id required", { status: 400 });
			return this.handlePairingTunnel(request, url, tunnelId);
		}

		const instanceId = url.searchParams.get("instance");
		if (!instanceId) {
			return new Response("instance param required", { status: 400 });
		}

		if (path === "/session/listen") {
			return this.handleListen(request, url, instanceId);
		}
		if (path === "/session/dial") {
			return this.handleDial(request, url, instanceId);
		}
		if (path.startsWith("/tunnel/")) {
			const tunnelId = path.slice("/tunnel/".length);
			if (!tunnelId) return new Response("tunnel_id required", { status: 400 });
			return this.handleTunnel(request, url, instanceId, tunnelId);
		}
		return new Response("not found", { status: 404 });
	}

	private async handleListen(request: Request, url: URL, instanceId: string): Promise<Response> {
		const token = extractToken(request, url);
		if (!token) return unauthorizedWithLog("/session/listen", "missing_token");

		const result = await verifyHomeCredential(token, this.env);
		if (!result.ok) return unauthorizedWithLog("/session/listen", result.reason);
		if (result.claims.instance_id !== instanceId) {
			return unauthorizedWithLog("/session/listen", "instance_mismatch");
		}

		const revEpoch = this.revocationEpoch;
		if (await isInstanceRevoked(this.env.DB, instanceId)) {
			return suspendedWithLog("/session/listen");
		}

		if (result.authMode === "free") {
			const nowMs = Date.now();
			await this.pruneExpiredFreeState(nowMs);
			if (result.claims.exp * 1000 <= nowMs) {
				return unauthorizedWithLog("/session/listen", "expired");
			}

			const priorLease = await this.loadFreeLease();
			if (priorLease && priorLease.jti !== result.claims.jti) {
				await this.flushCounter(priorLease.jti);
			}

			// Guard against suspension racing the D1 read or storage flush.
			if (this.revocationEpoch !== revEpoch && (await isInstanceRevoked(this.env.DB, instanceId))) {
				return suspendedWithLog("/session/listen");
			}

			const nextLease: FreeLease = {
				jti: result.claims.jti,
				iat: result.claims.iat,
				exp: result.claims.exp,
				ca_fp: result.claims.ca_fp,
				allow: result.claims.allow,
			};
			await this.activateFreeLease(nextLease);

			const listenerGeneration = await this.nextListenerGeneration();
			this.replaceExistingListeners(instanceId);

			const { client, server } = newPair();
			const att: Attachment = {
				role: "listen",
				instance_id: instanceId,
				auth_mode: "free",
				listener_generation: listenerGeneration,
			};
			server.serializeAttachment(att);
			this.ctx.acceptWebSocket(server, [tagListen(instanceId)]);

			await this.reconcileAlarmOrCleanIdle(Date.now());

			if (this.env.PRESENCE_HOLD_ENABLED === "true") {
				this.offerWaitingDials(server, instanceId, listenerGeneration);
			}

			return new Response(null, { status: 101, webSocket: client });
		}

		const row = await this.instanceRow(instanceId);
		if (row !== null && row.revoked_at !== null) {
			return suspendedWithLog("/session/listen");
		}
		if (row !== null && row.proof_iat !== null && row.service_token_jti !== result.claims.jti) {
			return unauthorizedWithLog("/session/listen", "superseded");
		}
		if (this.env.ENTITLEMENT_REQUIRED === "true" && !rowEntitled(row)) {
			return notEntitledResponse();
		}

		if (this.revocationEpoch !== revEpoch && (await isInstanceRevoked(this.env.DB, instanceId))) {
			return suspendedWithLog("/session/listen");
		}

		// Fallback to legacy listener: clear any active free lease so an earlier
		// free credential expiring later cannot close the legacy listener.
		const priorLease = await this.loadFreeLease();
		if (priorLease) {
			await this.flushCounter(priorLease.jti);
			this.freeLeaseCache = null;
			await this.ctx.storage.delete(FREE_LEASE_KEY);
			await this.reconcileAlarmOrCleanIdle(Date.now());
		}

		const listenerGeneration = await this.nextListenerGeneration();
		this.replaceExistingListeners(instanceId);

		const { client, server } = newPair();
		const att: Attachment = {
			role: "listen",
			instance_id: instanceId,
			auth_mode: "legacy",
			listener_generation: listenerGeneration,
		};
		server.serializeAttachment(att);
		this.ctx.acceptWebSocket(server, [tagListen(instanceId)]);

		if (this.env.PRESENCE_HOLD_ENABLED === "true") {
			this.offerWaitingDials(server, instanceId, listenerGeneration);
		}

		return new Response(null, { status: 101, webSocket: client });
	}

	private async handleDial(request: Request, url: URL, instanceId: string): Promise<Response> {
		const token = extractToken(request, url, true);
		if (!token) return unauthorizedWithLog("/session/dial", "missing_token");

		const result = await verifyToken(token, {
			jwksRaw: this.env.JWKS_PUBLIC,
			expectedIssuer: this.env.ISSUER,
			expectedScope: "session.dial",
		});
		if (!result.ok) return unauthorizedWithLog("/session/dial", result.reason);
		if (result.claims.instance_id !== instanceId) {
			return unauthorizedWithLog("/session/dial", "instance_mismatch");
		}

		const revEpoch = this.revocationEpoch;
		if (await isInstanceRevoked(this.env.DB, instanceId)) {
			return suspendedWithLog("/session/dial");
		}

		const nowMs = Date.now();
		await this.pruneExpiredFreeState(nowMs);
		const freeLease = await this.loadFreeLease();
		const activeFreeLease = freeLease && freeLease.exp * 1000 > nowMs ? freeLease : null;

		const listeners = this.ctx.getWebSockets(tagListen(instanceId));
		const liveListener = this.highestOfferableListener(listeners);
		const liveAtt = liveListener?.deserializeAttachment() as Attachment | null;
		const hasLiveFreeListener =
			liveListener !== undefined && liveAtt?.auth_mode === "free" && activeFreeLease !== null;

		if (hasLiveFreeListener && activeFreeLease) {
			if (this.revocationEpoch !== revEpoch && (await isInstanceRevoked(this.env.DB, instanceId))) {
				return suspendedWithLog("/session/dial");
			}
			const currentActive = this.countActiveFreeTunnels();
			if (
				this.env.SPL_ALLOWANCE_ENFORCED === "true" &&
				currentActive >= activeFreeLease.allow.conns
			) {
				log({ event: "allowance_exceeded", route: "/session/dial", reason: "conns_limit" });
				return new Response("concurrency limit exceeded", {
					status: 429,
					headers: { "retry-after": "5" },
				});
			}

			const recoverable = this.env.PRESENCE_HOLD_ENABLED === "true";
			const resp = this.brokerTunnel(liveListener, instanceId, recoverable, "free");
			if (resp.status === 101) {
				await this.recordPeakConns(activeFreeLease, this.countActiveFreeTunnels());
			}
			return resp;
		}

		if (this.env.ENTITLEMENT_REQUIRED === "true") {
			const entitled = await this.isEntitled(instanceId);
			if (!entitled) {
				// Once the free path is configured on this relay, any non-suspended
				// offline instance returns retryable 503 rather than terminal 402 so
				// away phones (including migrated homes with an expired legacy row
				// after >24h sleep) keep retrying and reconnect on wake without a
				// permanent migration marker. Legacy /session/listen still returns 402.
				if (isFreeReachConfigured(this.env)) {
					return new Response("no home listening", { status: 503 });
				}
				return notEntitledResponse();
			}
		}

		if (this.revocationEpoch !== revEpoch && (await isInstanceRevoked(this.env.DB, instanceId))) {
			return suspendedWithLog("/session/dial");
		}

		const recoverable = this.env.PRESENCE_HOLD_ENABLED === "true";
		if (recoverable) {
			const listener = this.highestOfferableListener(this.ctx.getWebSockets(tagListen(instanceId)));
			return this.brokerTunnel(listener, instanceId, true, "legacy");
		}
		const currentListeners = this.ctx.getWebSockets(tagListen(instanceId));
		if (currentListeners.length === 0) {
			return new Response("no home listening", { status: 503 });
		}

		return this.brokerTunnel(currentListeners[0], instanceId, false, "legacy");
	}

	override async alarm(): Promise<void> {
		const nowMs = Date.now();
		const pairMeta = await this.ctx.storage.get<PairWindowMeta>(PAIR_WINDOW_META_KEY);
		const pairWindows = this.ctx.getWebSockets(tagPairWindow());

		// RK-DO alarm path: closes open pair_window sockets unconditionally (preserving
		// immediate TTL backstop semantics) and also closes expired free pairing tunnels.
		if (pairMeta || pairWindows.length > 0) {
			for (const ws of pairWindows) {
				const att = ws.deserializeAttachment() as Attachment | null;
				if (att) {
					att.retired = true;
					ws.serializeAttachment(att);
				}
				try {
					ws.close(CLOSE_CODE_NORMAL, "window_expired");
				} catch {}
			}

			if (pairMeta?.auth_mode === "free") {
				this.closeFreePairingTunnels();
			}

			if (this.countOfferableSockets() === 0) {
				if (pairMeta) {
					await this.bestEffortUnregisterPairWindow(pairMeta.instance_id, pairMeta.pair_do_id);
				}
				await this.ctx.storage.deleteAlarm();
				await this.ctx.storage.deleteAll();
			}
			return;
		}

		await this.pruneExpiredFreeState(nowMs);
	}

	private async handlePairWindow(request: Request, url: URL): Promise<Response> {
		const token = extractToken(request, url);
		if (!token) return unauthorizedWithLog("/session/pair-window", "missing_token");

		const result = await verifyHomeCredential(token, this.env);
		if (!result.ok) return unauthorizedWithLog("/session/pair-window", result.reason);

		const instanceId = result.claims.instance_id;
		const revEpoch = this.revocationEpoch;
		if (await isInstanceRevoked(this.env.DB, instanceId)) {
			return suspendedWithLog("/session/pair-window");
		}

		if (result.authMode === "legacy") {
			const row = await this.env.DB.prepare(
				"SELECT revoked_at, service_token_jti, proof_iat FROM instances WHERE instance_id = ?",
			)
				.bind(instanceId)
				.first<{
					revoked_at: number | null;
					service_token_jti: string;
					proof_iat: number | null;
				}>();
			if (!row) {
				return unauthorizedWithLog("/session/pair-window", "not_enrolled");
			}
			if (row.revoked_at !== null) {
				return suspendedWithLog("/session/pair-window");
			}
			if (row.proof_iat !== null && row.service_token_jti !== result.claims.jti) {
				return unauthorizedWithLog("/session/pair-window", "superseded");
			}
		}

		const nowMs = Date.now();
		const windowExpMs =
			result.authMode === "free"
				? Math.min(nowMs + PAIR_WINDOW_TTL_MS, result.claims.exp * 1000)
				: nowMs + PAIR_WINDOW_TTL_MS;
		if (windowExpMs <= nowMs) {
			return unauthorizedWithLog("/session/pair-window", "expired");
		}

		// Register this RK-DO's opaque DurableObjectId string (never raw RK) on
		// the instance DO so suspension can close open pair windows and live
		// pairing tunnels immediately. Fail closed if registration fails.
		const pairDoId = this.ctx.id.toString();
		try {
			const namespace = this.env.INSTANCE as unknown as DurableObjectNamespace<InstanceDO>;
			const instanceStub = namespace.get(namespace.idFromName(instanceId));
			await instanceStub.registerPairWindow(instanceId, pairDoId, windowExpMs);
		} catch {
			log({ event: "internal_error", route: "/session/pair-window", reason: "no_window" });
			return new Response("pair window registration failed", { status: 503 });
		}

		if (this.revocationEpoch !== revEpoch && (await isInstanceRevoked(this.env.DB, instanceId))) {
			await this.bestEffortUnregisterPairWindow(instanceId, pairDoId);
			return suspendedWithLog("/session/pair-window");
		}

		for (const ws of this.ctx.getWebSockets(tagPairWindow())) {
			const prev = ws.deserializeAttachment() as Attachment | null;
			if (prev) {
				prev.retired = true;
				ws.serializeAttachment(prev);
			}
			try {
				ws.close(CLOSE_CODE_NORMAL, "replaced");
			} catch {}
		}

		const { client, server } = newPair();
		const att: Attachment = {
			role: "pair_window",
			instance_id: instanceId,
			auth_mode: result.authMode,
			window_exp_ms: windowExpMs,
			pair_do_id: pairDoId,
		};
		server.serializeAttachment(att);
		this.ctx.acceptWebSocket(server, [tagPairWindow()]);
		this.failedDials = 0;

		const meta: PairWindowMeta = {
			instance_id: instanceId,
			auth_mode: result.authMode,
			window_exp_ms: windowExpMs,
			pair_do_id: pairDoId,
		};
		await this.ctx.storage.put(PAIR_WINDOW_META_KEY, meta);
		await this.ctx.storage.setAlarm(windowExpMs);

		return new Response(null, { status: 101, webSocket: client });
	}

	private async handlePairDial(): Promise<Response> {
		if (this.failedDials > PAIR_DIAL_FAILED_LIMIT) {
			log({ event: "pair_dial_rejected", reason: "limited" });
			return unauthorizedResponse();
		}

		const windows = this.ctx.getWebSockets(tagPairWindow()).filter((ws) => this.isOfferable(ws));
		if (windows.length === 0) {
			this.failedDials++;
			log({ event: "pair_dial_rejected", reason: "no_window" });
			return unauthorizedResponse();
		}

		const window = windows[0];
		const watt = window.deserializeAttachment() as Attachment | null;
		if (!watt || watt.role !== "pair_window" || watt.retired) {
			this.failedDials++;
			log({ event: "pair_dial_rejected", reason: "no_window" });
			return unauthorizedResponse();
		}
		if (watt.window_exp_ms !== undefined && Date.now() >= watt.window_exp_ms) {
			await this.expirePairWindowNow(window, watt);
			this.failedDials++;
			log({ event: "pair_dial_rejected", reason: "no_window" });
			return unauthorizedResponse();
		}
		if (watt.signaled) {
			this.failedDials++;
			log({ event: "pair_dial_rejected", reason: "consumed" });
			return unauthorizedResponse();
		}
		// Anonymous pair-dial keeps a byte-identical coarse 401 on suspension.
		if (await isInstanceRevoked(this.env.DB, watt.instance_id)) {
			await this.closeRevokedPairWindow(watt.instance_id);
			this.failedDials++;
			log({ event: "pair_dial_rejected", reason: "no_window" });
			return unauthorizedResponse();
		}

		const resp = this.brokerTunnel(
			window,
			watt.instance_id,
			false,
			watt.auth_mode ?? "legacy",
			watt.window_exp_ms,
			watt.pair_do_id,
		);
		if (resp.status === 101) {
			watt.signaled = true;
			window.serializeAttachment(watt);
			return resp;
		}

		this.failedDials++;
		log({ event: "pair_dial_rejected", reason: "home_dropped" });
		return unauthorizedResponse();
	}

	private async handleTunnel(
		request: Request,
		url: URL,
		instanceId: string,
		tunnelId: string,
	): Promise<Response> {
		const token = extractToken(request, url);
		if (!token) return unauthorizedWithLog("/tunnel", "missing_token");

		const result = await verifyHomeCredential(token, this.env);
		if (!result.ok) return unauthorizedWithLog("/tunnel", result.reason);
		if (result.claims.instance_id !== instanceId) {
			return unauthorizedWithLog("/tunnel", "instance_mismatch");
		}

		const revEpoch = this.revocationEpoch;
		if (await isInstanceRevoked(this.env.DB, instanceId)) {
			return suspendedWithLog("/tunnel");
		}

		if (result.authMode === "free") {
			const nowMs = Date.now();
			await this.pruneExpiredFreeState(nowMs);
			const freeLease = await this.loadFreeLease();
			if (!freeLease || freeLease.exp * 1000 <= nowMs) {
				this.closeUnpairedFreeMobile(tunnelId, CLOSE_CODE_TRY_AGAIN_LATER, "credential_expired");
				return unauthorizedWithLog("/tunnel", "expired");
			}

			if (this.revocationEpoch !== revEpoch && (await isInstanceRevoked(this.env.DB, instanceId))) {
				return suspendedWithLog("/tunnel");
			}

			const existingActive = this.countActiveFreeTunnels(tunnelId);
			if (this.env.SPL_ALLOWANCE_ENFORCED === "true" && existingActive >= freeLease.allow.conns) {
				log({ event: "allowance_exceeded", route: "/tunnel", reason: "conns_limit" });
				this.closeUnpairedFreeMobile(tunnelId, CLOSE_CODE_TRY_AGAIN_LATER, "allowance_exceeded");
				return new Response("concurrency limit exceeded", {
					status: 429,
					headers: { "retry-after": "5" },
				});
			}

			const counter = await this.ensureCounterBuffer(freeLease);
			return this.attachHomeTunnel(tunnelId, instanceId, {
				authMode: "free",
				freeLease,
				counter,
			});
		}

		return this.attachHomeTunnel(tunnelId, instanceId, { authMode: "legacy" });
	}

	private async handlePairingTunnel(
		request: Request,
		url: URL,
		tunnelId: string,
	): Promise<Response> {
		const token = extractToken(request, url);
		if (!token) return unauthorizedWithLog("/tunnel", "missing_token");

		const result = await verifyHomeCredential(token, this.env);
		if (!result.ok) return unauthorizedWithLog("/tunnel", result.reason);

		const revEpoch = this.revocationEpoch;
		if (await isInstanceRevoked(this.env.DB, result.claims.instance_id)) {
			return suspendedWithLog("/tunnel");
		}

		const windows = this.ctx.getWebSockets(tagPairWindow()).filter((ws) => this.isOfferable(ws));
		if (windows.length === 0) {
			return unauthorizedWithLog("/tunnel", "no_window");
		}
		const watt = windows[0].deserializeAttachment() as Attachment | null;
		if (!watt || watt.role !== "pair_window" || watt.retired) {
			return unauthorizedWithLog("/tunnel", "no_window");
		}
		if (watt.window_exp_ms !== undefined && Date.now() >= watt.window_exp_ms) {
			await this.expirePairWindowNow(windows[0], watt);
			return unauthorizedWithLog("/tunnel", "no_window");
		}
		if (result.claims.instance_id !== watt.instance_id) {
			return unauthorizedWithLog("/tunnel", "instance_mismatch");
		}
		if (
			this.revocationEpoch !== revEpoch &&
			(await isInstanceRevoked(this.env.DB, result.claims.instance_id))
		) {
			return suspendedWithLog("/tunnel");
		}

		return this.attachHomeTunnel(tunnelId, result.claims.instance_id, {
			authMode: result.authMode,
			windowExpMs: watt.window_exp_ms,
			pairDoId: watt.pair_do_id,
		});
	}

	private async attachHomeTunnel(
		tunnelId: string,
		instanceId: string,
		options: {
			authMode: AuthMode;
			freeLease?: FreeLease;
			counter?: CounterBuffer;
			windowExpMs?: number;
			pairDoId?: string;
		},
	): Promise<Response> {
		// The mobile side must already be attached — otherwise there's no
		// tunnel to pair into. (If the mobile has disconnected, we refuse the
		// home-side attach; fresh dial mints a new tunnel_id.)
		const mobilePeers = this.ctx
			.getWebSockets(tagTunnelMobile(tunnelId))
			.filter((ws) => this.isOfferable(ws));
		if (mobilePeers.length === 0) {
			return new Response("no mobile for tunnel_id", { status: 404 });
		}
		const mobile = mobilePeers[0];
		const mobileAttachment = mobile.deserializeAttachment() as Attachment | null;
		if (mobileAttachment?.paired === true) {
			return new Response("tunnel already paired", { status: 409 });
		}

		// Pre-check buffered pending bytes against enforced byte allowance before
		// accepting the home socket so an over-cap drain closes cleanly (1008/429)
		// instead of triggering an internal 500.
		const homeTag = tagTunnelHome(tunnelId);
		const pendingBytes = this.pending.get(homeTag)?.bytes ?? 0;
		if (
			options.authMode === "free" &&
			options.freeLease &&
			options.counter &&
			pendingBytes > 0 &&
			this.env.SPL_ALLOWANCE_ENFORCED === "true" &&
			options.counter.bytes + pendingBytes > options.freeLease.allow.bytes
		) {
			await this.flushCounter(options.freeLease.jti);
			log({ event: "allowance_exceeded", route: "/tunnel", reason: "bytes_limit" });
			this.closeTunnel(tunnelId, CLOSE_CODE_POLICY_VIOLATION, "allowance_exceeded");
			return new Response("allowance exceeded", { status: 429 });
		}

		// Cardinality: at most one home tunnel WS per tunnel_id.
		const existing = this.ctx.getWebSockets(homeTag);
		for (const ws of existing) {
			const attachment = ws.deserializeAttachment() as Attachment | null;
			if (attachment) {
				attachment.retired = true;
				ws.serializeAttachment(attachment);
			}
			try {
				ws.close(CLOSE_CODE_NORMAL, "replaced");
			} catch {}
		}

		const { client, server } = newPair();
		const att: Attachment = {
			role: "tunnel_home",
			tunnel_id: tunnelId,
			instance_id: instanceId,
			auth_mode: options.authMode,
			...(options.windowExpMs !== undefined ? { window_exp_ms: options.windowExpMs } : {}),
			...(options.pairDoId !== undefined ? { pair_do_id: options.pairDoId } : {}),
		};
		server.serializeAttachment(att);
		this.ctx.acceptWebSocket(server, [homeTag]);
		if (!this.drainPending(tunnelId, homeTag, server)) {
			return new Response("pending drain failed", { status: 500 });
		}
		if (mobileAttachment) {
			let updated = false;
			if (mobileAttachment.paired === false) {
				mobileAttachment.paired = true;
				updated = true;
			}
			if (options.authMode === "free" && mobileAttachment.auth_mode !== "free") {
				mobileAttachment.auth_mode = "free";
				updated = true;
			}
			if (updated) mobile.serializeAttachment(mobileAttachment);
		}
		this.clearAttachLease(tunnelId);

		if (options.authMode === "free" && options.freeLease && options.counter) {
			if (pendingBytes > 0) {
				options.counter.bytes += pendingBytes;
				options.counter.dirtyBytes += pendingBytes;
			}
			const currentActive = this.countActiveFreeTunnels();
			if (currentActive > options.counter.peakConns) {
				options.counter.peakConns = currentActive;
			}
			if (
				options.counter.dirtyBytes >= options.counter.flushThreshold ||
				options.counter.peakConns > options.counter.persistedPeakConns
			) {
				await this.flushCounter(options.freeLease.jti);
			}
		}

		return new Response(null, { status: 101, webSocket: client });
	}

	override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
		const att = ws.deserializeAttachment() as Attachment | null;
		if (!att || att.retired) return;

		// The listen WS is a signaling surface and sends nothing in v1.
		// A dial has already morphed into tunnel_mobile, so anything delivered
		// on it flows through the forwarding path below.
		if (att.role === "listen") return;
		if (att.role === "pair_window") return;

		if (!att.tunnel_id) return;
		const tunnelId = att.tunnel_id;

		// Free pairing tunnels on RK-DO enforce window/credential expiry lazily.
		if (att.window_exp_ms !== undefined) {
			if (att.auth_mode === "free" && Date.now() >= att.window_exp_ms) {
				this.closeTunnel(tunnelId, CLOSE_CODE_TRY_AGAIN_LATER, "credential_expired");
				await this.maybeCleanupIdlePairDo(att.instance_id, att.pair_do_id);
				return;
			}
		}

		const direction: Direction = att.role === "tunnel_mobile" ? "mobile_to_home" : "home_to_mobile";
		const peerTag =
			att.role === "tunnel_mobile" ? tagTunnelHome(tunnelId) : tagTunnelMobile(tunnelId);
		const peers = this.ctx.getWebSockets(peerTag);
		const byteCount = measure(message);

		if (peers.length === 0) {
			// Peer not yet attached — buffer, enforcing the cap.
			const buf = this.pending.get(peerTag) ?? { frames: [], bytes: 0 };
			if (buf.bytes + byteCount > PENDING_BUFFER_CAP_BYTES) {
				log({ event: "pending_buffer_overflow" });
				this.closeTunnel(tunnelId, CLOSE_CODE_MESSAGE_TOO_BIG, "pending_buffer_overflow");
				this.pending.delete(peerTag);
				return;
			}
			buf.frames.push(message);
			buf.bytes += byteCount;
			this.pending.set(peerTag, buf);
			if (
				direction === "mobile_to_home" &&
				att.paired === false &&
				this.env.PRESENCE_HOLD_ENABLED === "true"
			) {
				this.startAttachLease(tunnelId, ws);
			}

			return;
		}

		// Regular instance-DO free-path tunnel: enforce active lease expiry and
		// attribute forwarded bytes to the currently active issuance (R6, R11).
		const peerAtt = peers[0].deserializeAttachment() as Attachment | null;
		const isFreeInstanceTunnel =
			att.window_exp_ms === undefined &&
			(att.auth_mode === "free" || peerAtt?.auth_mode === "free");

		let activeFreeLease: FreeLease | null = null;
		let activeCounter: CounterBuffer | null = null;
		if (isFreeInstanceTunnel) {
			const nowMs = Date.now();
			const lease = await this.loadFreeLease();
			if (!lease || lease.exp * 1000 <= nowMs) {
				await this.pruneExpiredFreeState(nowMs);
				this.closeTunnel(tunnelId, CLOSE_CODE_TRY_AGAIN_LATER, "credential_expired");
				return;
			}
			activeFreeLease = lease;
			activeCounter = await this.ensureCounterBuffer(lease);
			if (
				this.env.SPL_ALLOWANCE_ENFORCED === "true" &&
				activeCounter.bytes + byteCount > lease.allow.bytes
			) {
				await this.flushCounter(lease.jti);
				log({ event: "allowance_exceeded", reason: "bytes_limit" });
				this.closeTunnel(tunnelId, CLOSE_CODE_POLICY_VIOLATION, "allowance_exceeded");
				return;
			}
		}

		try {
			peers[0].send(message);
		} catch {
			log({ event: "internal_error", reason: "forward_send_failed" });
			this.closeTunnel(tunnelId, CLOSE_CODE_INTERNAL_ERROR, "forward_send_failed");
			return;
		}

		if (activeFreeLease && activeCounter) {
			activeCounter.bytes += byteCount;
			activeCounter.dirtyBytes += byteCount;
			if (activeCounter.dirtyBytes >= activeCounter.flushThreshold) {
				await this.flushCounter(activeFreeLease.jti);
			}
		}
	}

	override async webSocketClose(
		ws: WebSocket,
		code: number,
		_reason: string,
		_wasClean: boolean,
	): Promise<void> {
		// 1005 and 1006 describe received closes; neither can be sent on the wire.
		const peerCode = code === 1005 || code === 1006 ? CLOSE_CODE_NORMAL : code;
		// Complete the originating handshake on compatibility dates before 2026-04-07.
		ws.close(peerCode, "peer_closed");
		const att = ws.deserializeAttachment() as Attachment | null;
		if (!att) return;
		if (att.retired) return;

		if (att.role === "listen" && att.auth_mode === "free") {
			this.closeUnpairedFreeWaitingDials(att.instance_id);
			return;
		}

		if (att.role === "pair_window") {
			await this.maybeCleanupIdlePairDo(att.instance_id, att.pair_do_id);
			return;
		}

		if (att.role === "tunnel_home" || att.role === "tunnel_mobile") {
			const tunnelId = att.tunnel_id;
			if (!tunnelId) return;
			this.closeTunnel(tunnelId, peerCode, "peer_closed", att.role);
			if (att.window_exp_ms !== undefined) {
				await this.maybeCleanupIdlePairDo(att.instance_id, att.pair_do_id);
			} else if (att.auth_mode === "free") {
				await this.flushActiveCounterIfUnexpired();
			}
		}
	}

	override async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
		const att = ws.deserializeAttachment() as Attachment | null;
		if (!att) return;
		if (att.retired) return;
		if (att.role === "tunnel_mobile" && att.paired === false) {
			att.retired = true;
			ws.serializeAttachment(att);
			if (att.tunnel_id) this.clearAttachLease(att.tunnel_id);
		}
		log({ event: "internal_error", reason: "ws_error" });
		if (att.role === "listen" && att.auth_mode === "free") {
			this.closeUnpairedFreeWaitingDials(att.instance_id);
			return;
		}
		if (att.role === "pair_window") {
			await this.maybeCleanupIdlePairDo(att.instance_id, att.pair_do_id);
			return;
		}
		if (att.role === "tunnel_home" || att.role === "tunnel_mobile") {
			const tunnelId = att.tunnel_id;
			if (!tunnelId) return;
			this.closeTunnel(tunnelId, CLOSE_CODE_NORMAL, "ws_error", att.role);
			if (att.window_exp_ms !== undefined) {
				await this.maybeCleanupIdlePairDo(att.instance_id, att.pair_do_id);
			} else if (att.auth_mode === "free") {
				await this.flushActiveCounterIfUnexpired();
			}
		}
	}

	// Called after a grant push leaves the instance without an entitlement. The
	// listen and dial gates refuse only new sockets, so without this a live
	// listener, its tunnels and any held dial outlive the grant for as long as
	// either side keeps them open. Spares homes currently admitted under an
	// active unexpired free-path lease (sign-in closure isolation).
	async closeUnentitled(instanceId: string): Promise<void> {
		if (this.env.ENTITLEMENT_REQUIRED !== "true") return;
		if (await this.isEntitled(instanceId)) return;
		const nowMs = Date.now();
		await this.pruneExpiredFreeState(nowMs);
		const freeLease = await this.loadFreeLease();
		if (freeLease && freeLease.exp * 1000 > nowMs) {
			return;
		}
		for (const tunnelId of [...this.attachLeases.keys()]) this.clearAttachLease(tunnelId);
		this.pending.clear();
		for (const ws of this.ctx.getWebSockets()) {
			const att = ws.deserializeAttachment() as Attachment | null;
			if (!att || att.instance_id !== instanceId) continue;
			att.retired = true;
			ws.serializeAttachment(att);
			try {
				ws.close(CLOSE_CODE_NOT_ENTITLED, "not entitled");
			} catch {}
		}
	}

	// Operator suspension (rowless-safe): immediately closes every live socket
	// on this instance DO and signals all transiently registered RK-DOs to close
	// open pair windows and live pairing tunnels, then clears DO storage.
	async closeRevoked(instanceId: string): Promise<void> {
		this.revocationEpoch++;
		for (const tunnelId of [...this.attachLeases.keys()]) this.clearAttachLease(tunnelId);
		this.pending.clear();
		this.counterBuffers.clear();
		this.counterLoads.clear();
		this.freeLeaseCache = null;
		this.freeLeaseLoad = null;

		for (const ws of this.ctx.getWebSockets()) {
			const att = ws.deserializeAttachment() as Attachment | null;
			if (!att || att.instance_id !== instanceId) continue;
			att.retired = true;
			ws.serializeAttachment(att);
			try {
				ws.close(CLOSE_CODE_UNAUTHORIZED, "revoked");
			} catch {}
		}

		const pairWindows = await this.ctx.storage.get<Record<string, number>>(PAIR_WINDOWS_KEY);
		const pairDoIds = pairWindows ? Object.keys(pairWindows) : [];

		if (pairDoIds.length > 0) {
			const namespace = this.env.INSTANCE as unknown as DurableObjectNamespace<InstanceDO>;
			await Promise.allSettled(
				pairDoIds.map(async (pairDoId) => {
					const rkStub = namespace.get(namespace.idFromString(pairDoId));
					await rkStub.closeRevokedPairWindow(instanceId);
				}),
			);
		}

		if (this.countOfferableSockets() === 0) {
			await this.ctx.storage.deleteAlarm();
			await this.ctx.storage.deleteAll();
		} else {
			const counterKeys = [
				...(await this.ctx.storage.list({ prefix: FREE_COUNTER_PREFIX })).keys(),
			];
			const toDelete = [FREE_LEASE_KEY, PAIR_WINDOWS_KEY, ...counterKeys];
			await this.ctx.storage.delete(toDelete);
			await this.reconcileAlarmOrCleanIdle(Date.now());
		}
	}

	async closeRevokedPairWindow(instanceId: string): Promise<void> {
		this.revocationEpoch++;
		for (const tunnelId of [...this.attachLeases.keys()]) this.clearAttachLease(tunnelId);
		this.pending.clear();
		for (const ws of this.ctx.getWebSockets()) {
			const att = ws.deserializeAttachment() as Attachment | null;
			if (!att || att.instance_id !== instanceId) continue;
			att.retired = true;
			ws.serializeAttachment(att);
			try {
				ws.close(CLOSE_CODE_UNAUTHORIZED, "revoked");
			} catch {}
		}
		if (this.countOfferableSockets() === 0) {
			await this.ctx.storage.deleteAlarm();
			await this.ctx.storage.deleteAll();
		}
	}

	async registerPairWindow(
		_instanceId: string,
		pairDoId: string,
		windowExpMs: number,
	): Promise<void> {
		const nowMs = Date.now();
		const current = (await this.ctx.storage.get<Record<string, number>>(PAIR_WINDOWS_KEY)) ?? {};
		const next: Record<string, number> = {};
		for (const [id, expMs] of Object.entries(current)) {
			if (expMs > nowMs) next[id] = expMs;
		}
		if (windowExpMs > nowMs) {
			next[pairDoId] = windowExpMs;
		}
		if (Object.keys(next).length > 0) {
			await this.ctx.storage.put(PAIR_WINDOWS_KEY, next);
		} else {
			await this.ctx.storage.delete(PAIR_WINDOWS_KEY);
		}
		await this.reconcileAlarmOrCleanIdle(nowMs);
	}

	async unregisterPairWindow(_instanceId: string, pairDoId: string): Promise<void> {
		const nowMs = Date.now();
		const current = await this.ctx.storage.get<Record<string, number>>(PAIR_WINDOWS_KEY);
		if (current && pairDoId in current) {
			const next: Record<string, number> = {};
			for (const [id, expMs] of Object.entries(current)) {
				if (id !== pairDoId && expMs > nowMs) next[id] = expMs;
			}
			if (Object.keys(next).length > 0) {
				await this.ctx.storage.put(PAIR_WINDOWS_KEY, next);
			} else {
				await this.ctx.storage.delete(PAIR_WINDOWS_KEY);
			}
		}
		await this.reconcileAlarmOrCleanIdle(nowMs);
	}

	// Helpers

	private async loadFreeLease(): Promise<FreeLease | null> {
		if (this.freeLeaseCache !== undefined) return this.freeLeaseCache;
		if (!this.freeLeaseLoad) {
			this.freeLeaseLoad = this.ctx.storage.get<FreeLease>(FREE_LEASE_KEY).then((value) => {
				const resolved = value ?? null;
				this.freeLeaseCache = resolved;
				this.freeLeaseLoad = null;
				return resolved;
			});
		}
		return this.freeLeaseLoad;
	}

	private async activateFreeLease(lease: FreeLease): Promise<void> {
		this.freeLeaseCache = lease;
		this.freeLeaseLoad = null;
		await this.ctx.storage.put(FREE_LEASE_KEY, lease);

		const existing = await this.loadExistingCounterBuffer(lease.jti, lease.allow.bytes);
		const currentActive = this.countActiveFreeTunnels();
		if (existing && existing.exp * 1000 > Date.now()) {
			existing.exp = lease.exp;
			existing.flushThreshold = counterFlushThreshold(lease.allow.bytes);
			if (currentActive > existing.peakConns) {
				existing.peakConns = currentActive;
			}
			await this.flushCounter(lease.jti);
		} else {
			const fresh: CounterBuffer = {
				jti: lease.jti,
				exp: lease.exp,
				bytes: 0,
				peakConns: currentActive,
				dirtyBytes: 0,
				persistedPeakConns: currentActive,
				flushThreshold: counterFlushThreshold(lease.allow.bytes),
			};
			this.counterBuffers.set(lease.jti, fresh);
			await this.ctx.storage.put<FreeCounter>(freeCounterKey(lease.jti), {
				jti: lease.jti,
				exp: lease.exp,
				bytes_forwarded: 0,
				peak_conns: currentActive,
			});
		}

		await this.enforceCounterCap(lease.jti);
	}

	private async enforceCounterCap(activeJti: string): Promise<void> {
		const entries = await this.ctx.storage.list<FreeCounter>({ prefix: FREE_COUNTER_PREFIX });
		if (entries.size <= MAX_RETAINED_COUNTERS) return;

		const inactive: Array<{ key: string; jti: string; exp: number }> = [];
		for (const [key, counter] of entries) {
			if (counter.jti !== activeJti) {
				inactive.push({ key, jti: counter.jti, exp: counter.exp });
			}
		}
		inactive.sort((a, b) => a.exp - b.exp);
		const excess = entries.size - MAX_RETAINED_COUNTERS;
		const toDrop = inactive.slice(0, excess);
		for (const item of toDrop) {
			this.counterBuffers.delete(item.jti);
			this.counterLoads.delete(item.jti);
		}
		if (toDrop.length > 0) {
			await this.ctx.storage.delete(toDrop.map((item) => item.key));
		}
	}

	private async loadExistingCounterBuffer(
		jti: string,
		allowBytes: number,
	): Promise<CounterBuffer | null> {
		const cached = this.counterBuffers.get(jti);
		if (cached) return cached;
		const existingLoad = this.counterLoads.get(jti);
		if (existingLoad) return existingLoad;

		const load = this.ctx.storage.get<FreeCounter>(freeCounterKey(jti)).then((stored) => {
			this.counterLoads.delete(jti);
			const raceCached = this.counterBuffers.get(jti);
			if (raceCached) return raceCached;
			if (!stored) return null;
			const buf: CounterBuffer = {
				jti: stored.jti,
				exp: stored.exp,
				bytes: stored.bytes_forwarded,
				peakConns: stored.peak_conns,
				dirtyBytes: 0,
				persistedPeakConns: stored.peak_conns,
				flushThreshold: counterFlushThreshold(allowBytes),
			};
			this.counterBuffers.set(jti, buf);
			return buf;
		});
		this.counterLoads.set(jti, load);
		return load;
	}

	private async ensureCounterBuffer(lease: FreeLease): Promise<CounterBuffer> {
		const existing = await this.loadExistingCounterBuffer(lease.jti, lease.allow.bytes);
		if (existing) {
			existing.flushThreshold = counterFlushThreshold(lease.allow.bytes);
			return existing;
		}
		const fresh: CounterBuffer = {
			jti: lease.jti,
			exp: lease.exp,
			bytes: 0,
			peakConns: 0,
			dirtyBytes: 0,
			persistedPeakConns: 0,
			flushThreshold: counterFlushThreshold(lease.allow.bytes),
		};
		this.counterBuffers.set(lease.jti, fresh);
		return fresh;
	}

	private async flushCounter(jti: string): Promise<void> {
		const buf = this.counterBuffers.get(jti);
		if (!buf || buf.exp * 1000 <= Date.now()) return;
		if (buf.dirtyBytes === 0 && buf.peakConns === buf.persistedPeakConns) return;

		const bytes = buf.bytes;
		const peakConns = buf.peakConns;
		buf.dirtyBytes = 0;
		buf.persistedPeakConns = peakConns;
		await this.ctx.storage.put<FreeCounter>(freeCounterKey(jti), {
			jti: buf.jti,
			exp: buf.exp,
			bytes_forwarded: bytes,
			peak_conns: peakConns,
		});
	}

	private async flushActiveCounterIfUnexpired(): Promise<void> {
		const lease = await this.loadFreeLease();
		if (!lease || lease.exp * 1000 <= Date.now()) return;
		await this.flushCounter(lease.jti);
	}

	private async recordPeakConns(lease: FreeLease, currentActive: number): Promise<void> {
		const counter = await this.ensureCounterBuffer(lease);
		if (currentActive > counter.peakConns) {
			counter.peakConns = currentActive;
			await this.flushCounter(lease.jti);
		}
	}

	private async pruneExpiredFreeState(nowMs: number): Promise<void> {
		const expiredKeys: string[] = [];
		const counters = await this.ctx.storage.list<FreeCounter>({ prefix: FREE_COUNTER_PREFIX });
		for (const [key, counter] of counters) {
			if (counter.exp * 1000 <= nowMs) {
				expiredKeys.push(key);
				this.counterBuffers.delete(counter.jti);
				this.counterLoads.delete(counter.jti);
			}
		}

		const lease = await this.loadFreeLease();
		if (lease && lease.exp * 1000 <= nowMs) {
			this.freeLeaseCache = null;
			this.freeLeaseLoad = null;
			this.counterBuffers.delete(lease.jti);
			this.counterLoads.delete(lease.jti);
			expiredKeys.push(FREE_LEASE_KEY);
			expiredKeys.push(freeCounterKey(lease.jti));
			this.closeExpiredFreeSockets();
		}

		if (expiredKeys.length > 0) {
			await this.ctx.storage.delete([...new Set(expiredKeys)]);
		}

		const pairWindows = await this.ctx.storage.get<Record<string, number>>(PAIR_WINDOWS_KEY);
		if (pairWindows) {
			const kept: Record<string, number> = {};
			let changed = false;
			for (const [id, expMs] of Object.entries(pairWindows)) {
				if (expMs > nowMs) {
					kept[id] = expMs;
				} else {
					changed = true;
				}
			}
			if (changed) {
				if (Object.keys(kept).length > 0) {
					await this.ctx.storage.put(PAIR_WINDOWS_KEY, kept);
				} else {
					await this.ctx.storage.delete(PAIR_WINDOWS_KEY);
				}
			}
		}

		await this.reconcileAlarmOrCleanIdle(nowMs);
	}

	private async reconcileAlarmOrCleanIdle(nowMs: number): Promise<void> {
		let nextAlarmMs: number | null = null;
		const consider = (tsMs: number) => {
			if (tsMs <= nowMs) return;
			if (nextAlarmMs === null || tsMs < nextAlarmMs) nextAlarmMs = tsMs;
		};

		const lease = await this.loadFreeLease();
		if (lease) consider(lease.exp * 1000);

		const counters = await this.ctx.storage.list<FreeCounter>({ prefix: FREE_COUNTER_PREFIX });
		for (const [, counter] of counters) {
			consider(counter.exp * 1000);
		}

		const pairWindows = await this.ctx.storage.get<Record<string, number>>(PAIR_WINDOWS_KEY);
		if (pairWindows) {
			for (const expMs of Object.values(pairWindows)) {
				consider(expMs);
			}
		}

		if (nextAlarmMs !== null) {
			await this.ctx.storage.setAlarm(nextAlarmMs);
			return;
		}

		if (this.countOfferableSockets() === 0) {
			this.counterBuffers.clear();
			this.counterLoads.clear();
			this.freeLeaseCache = null;
			this.freeLeaseLoad = null;
			await this.ctx.storage.deleteAlarm();
			await this.ctx.storage.deleteAll();
		}
	}

	private closeExpiredFreeSockets(): void {
		for (const ws of this.ctx.getWebSockets()) {
			const att = ws.deserializeAttachment() as Attachment | null;
			if (!att || att.auth_mode !== "free") continue;
			att.retired = true;
			ws.serializeAttachment(att);
			if (att.tunnel_id) {
				this.clearAttachLease(att.tunnel_id);
				this.pending.delete(tagTunnelHome(att.tunnel_id));
				this.pending.delete(tagTunnelMobile(att.tunnel_id));
			}
			const code = att.role === "listen" ? CLOSE_CODE_UNAUTHORIZED : CLOSE_CODE_TRY_AGAIN_LATER;
			try {
				ws.close(code, "credential_expired");
			} catch {}
		}
	}

	private closeFreePairingTunnels(): void {
		for (const ws of this.ctx.getWebSockets()) {
			const att = ws.deserializeAttachment() as Attachment | null;
			if (!att || att.auth_mode !== "free") continue;
			if (att.role !== "tunnel_home" && att.role !== "tunnel_mobile") continue;
			att.retired = true;
			ws.serializeAttachment(att);
			if (att.tunnel_id) {
				this.clearAttachLease(att.tunnel_id);
				this.pending.delete(tagTunnelHome(att.tunnel_id));
				this.pending.delete(tagTunnelMobile(att.tunnel_id));
			}
			try {
				ws.close(CLOSE_CODE_TRY_AGAIN_LATER, "credential_expired");
			} catch {}
		}
	}

	private closeUnpairedFreeMobile(tunnelId: string, code: number, reason: TunnelCloseReason): void {
		const homeTag = tagTunnelHome(tunnelId);
		const mobileTag = tagTunnelMobile(tunnelId);
		if (this.ctx.getWebSockets(homeTag).some((ws) => this.isOfferable(ws))) return;
		const mobiles = this.ctx.getWebSockets(mobileTag).filter((ws) => this.isOfferable(ws));
		if (mobiles.length === 0) return;
		const att = mobiles[0].deserializeAttachment() as Attachment | null;
		if (!att || att.auth_mode !== "free" || att.paired === true) return;
		this.closeTunnel(tunnelId, code, reason);
	}

	private closeUnpairedFreeWaitingDials(instanceId: string): void {
		for (const ws of this.ctx.getWebSockets(tagWaiting(instanceId))) {
			if (!this.isOfferable(ws)) continue;
			const att = ws.deserializeAttachment() as Attachment | null;
			if (!att || att.retired || att.auth_mode !== "free" || att.paired !== false) continue;
			att.retired = true;
			ws.serializeAttachment(att);
			if (att.tunnel_id) {
				this.clearAttachLease(att.tunnel_id);
				this.pending.delete(tagTunnelHome(att.tunnel_id));
				this.pending.delete(tagTunnelMobile(att.tunnel_id));
			}
			try {
				ws.close(CLOSE_CODE_TRY_AGAIN_LATER, "home_offline");
			} catch {}
		}
	}

	private async expirePairWindowNow(window: WebSocket, watt: Attachment): Promise<void> {
		watt.retired = true;
		window.serializeAttachment(watt);
		try {
			window.close(CLOSE_CODE_NORMAL, "window_expired");
		} catch {}
		if (watt.auth_mode === "free") {
			this.closeFreePairingTunnels();
		}
		await this.maybeCleanupIdlePairDo(watt.instance_id, watt.pair_do_id);
	}

	private async maybeCleanupIdlePairDo(instanceId: string, pairDoId?: string): Promise<void> {
		if (this.countOfferableSockets() > 0) return;
		const meta = await this.ctx.storage.get<PairWindowMeta>(PAIR_WINDOW_META_KEY);
		const targetInstanceId = meta?.instance_id ?? instanceId;
		const targetPairDoId = meta?.pair_do_id ?? pairDoId;
		if (targetPairDoId) {
			await this.bestEffortUnregisterPairWindow(targetInstanceId, targetPairDoId);
		}
		await this.ctx.storage.deleteAlarm();
		await this.ctx.storage.deleteAll();
	}

	private async bestEffortUnregisterPairWindow(
		instanceId: string,
		pairDoId: string,
	): Promise<void> {
		try {
			const namespace = this.env.INSTANCE as unknown as DurableObjectNamespace<InstanceDO>;
			const instanceStub = namespace.get(namespace.idFromName(instanceId));
			await instanceStub.unregisterPairWindow(instanceId, pairDoId);
		} catch {}
	}

	private replaceExistingListeners(instanceId: string): void {
		// WS-tag cardinality: at most one active listen WS per instance.
		const existing = this.ctx
			.getWebSockets(tagListen(instanceId))
			.filter((ws) => this.isOfferable(ws));
		for (const ws of existing) {
			const attachment = ws.deserializeAttachment() as Attachment | null;
			if (attachment) {
				attachment.retired = true;
				ws.serializeAttachment(attachment);
			}
			try {
				ws.close(CLOSE_CODE_NORMAL, "replaced");
			} catch {}
		}
	}

	private countOfferableSockets(): number {
		let count = 0;
		for (const ws of this.ctx.getWebSockets()) {
			if (this.isOfferable(ws)) count++;
		}
		return count;
	}

	private countActiveFreeTunnels(excludingTunnelId?: string): number {
		const ids = new Set<string>();
		for (const ws of this.ctx.getWebSockets()) {
			if (!this.isOfferable(ws)) continue;
			const att = ws.deserializeAttachment() as Attachment | null;
			if (!att || att.retired || att.auth_mode !== "free" || !att.tunnel_id) continue;
			if (att.role !== "tunnel_mobile" && att.role !== "tunnel_home") continue;
			if (excludingTunnelId && att.tunnel_id === excludingTunnelId) continue;
			ids.add(att.tunnel_id);
		}
		return ids.size;
	}

	private async isEntitled(instanceId: string): Promise<boolean> {
		return rowEntitled(await this.instanceRow(instanceId));
	}

	private instanceRow(instanceId: string): Promise<InstanceRow | null> {
		return this.env.DB.prepare(
			"SELECT entitled_until, revoked_at, service_token_jti, proof_iat FROM instances WHERE instance_id = ?",
		)
			.bind(instanceId)
			.first<InstanceRow>();
	}

	private async nextListenerGeneration(): Promise<number> {
		let next = 0;
		await this.ctx.blockConcurrencyWhile(async () => {
			const current = (await this.ctx.storage.get<number>(LISTENER_GENERATION_KEY)) ?? 0;
			next = current + 1;
			await this.ctx.storage.put(LISTENER_GENERATION_KEY, next);
		});
		return next;
	}

	private isOfferable(ws: WebSocket): boolean {
		return ws.readyState === WebSocket.OPEN;
	}

	private highestOfferableListener(listeners: WebSocket[]): WebSocket | undefined {
		let selected: WebSocket | undefined;
		let generation = -1;
		for (const listener of listeners) {
			if (!this.isOfferable(listener)) continue;
			const att = listener.deserializeAttachment() as Attachment | null;
			if (att?.role !== "listen" || att.listener_generation === undefined) continue;
			if (att.listener_generation > generation) {
				selected = listener;
				generation = att.listener_generation;
			}
		}
		return selected;
	}

	private acceptMobileTunnel(
		instanceId: string,
		tunnelId: string,
		tags: string[],
		recoverable: boolean,
		authMode: AuthMode,
		windowExpMs?: number,
		pairDoId?: string,
	): { client: WebSocket; server: WebSocket } {
		const { client, server } = newPair();
		const att: Attachment = {
			role: "tunnel_mobile",
			tunnel_id: tunnelId,
			instance_id: instanceId,
			auth_mode: authMode,
			paired: recoverable ? false : undefined,
			...(windowExpMs !== undefined ? { window_exp_ms: windowExpMs } : {}),
			...(pairDoId !== undefined ? { pair_do_id: pairDoId } : {}),
		};
		server.serializeAttachment(att);
		this.ctx.acceptWebSocket(server, tags);

		return { client, server };
	}

	private signalIncoming(listener: WebSocket, tunnelId: string): boolean {
		try {
			listener.send(JSON.stringify({ type: "incoming", tunnel_id: tunnelId }));
			return true;
		} catch {
			return false;
		}
	}

	private brokerTunnel(
		listener: WebSocket | undefined,
		instanceId: string,
		recoverable: boolean,
		authMode: AuthMode = "legacy",
		windowExpMs?: number,
		pairDoId?: string,
	): Response {
		const tunnelId = crypto.randomUUID();
		const tags = recoverable
			? [tagWaiting(instanceId), tagTunnelMobile(tunnelId)]
			: [tagTunnelMobile(tunnelId)];
		const { client, server } = this.acceptMobileTunnel(
			instanceId,
			tunnelId,
			tags,
			recoverable,
			authMode,
			windowExpMs,
			pairDoId,
		);

		const listenerAttachment = listener?.deserializeAttachment() as Attachment | null;
		const generation = recoverable ? listenerAttachment?.listener_generation : undefined;
		if (listener && this.offerTunnel(listener, tunnelId, generation)) {
			return new Response(null, { status: 101, webSocket: client });
		}
		if (recoverable) {
			return new Response(null, { status: 101, webSocket: client });
		}
		try {
			server.close(CLOSE_CODE_NORMAL, "home offline");
		} catch {}
		return new Response("home unreachable", { status: 503 });
	}

	private offerWaitingDials(listener: WebSocket, instanceId: string, generation: number): void {
		const waiting = this.ctx
			.getWebSockets(tagWaiting(instanceId))
			.map((ws) => ({ ws, att: ws.deserializeAttachment() as Attachment | null }))
			.filter(
				(entry): entry is { ws: WebSocket; att: Attachment & { tunnel_id: string } } =>
					this.isOfferable(entry.ws) &&
					entry.att?.role === "tunnel_mobile" &&
					entry.att.paired === false &&
					entry.att.retired !== true &&
					typeof entry.att.tunnel_id === "string" &&
					entry.att.last_offered_generation !== generation,
			)
			.sort((a, b) => a.att.tunnel_id.localeCompare(b.att.tunnel_id));
		for (const entry of waiting) {
			if (!this.isHighestListenerGeneration(listener, instanceId, generation)) return;
			if (!this.offerTunnel(listener, entry.att.tunnel_id, generation)) return;
		}
	}

	private isHighestListenerGeneration(
		listener: WebSocket,
		instanceId: string,
		generation: number,
	): boolean {
		const att = listener.deserializeAttachment() as Attachment | null;
		if (!this.isOfferable(listener) || att?.listener_generation !== generation) return false;
		const highest = this.highestOfferableListener(this.ctx.getWebSockets(tagListen(instanceId)));
		return highest === listener;
	}

	private offerTunnel(listener: WebSocket, tunnelId: string, generation?: number): boolean {
		if (!this.isOfferable(listener) || !this.signalIncoming(listener, tunnelId)) {
			try {
				listener.close(CLOSE_CODE_NORMAL, "stale listener");
			} catch {}
			return false;
		}
		if (generation !== undefined) {
			const mobile = this.ctx.getWebSockets(tagTunnelMobile(tunnelId))[0];
			const att = mobile?.deserializeAttachment() as Attachment | null;
			if (mobile && att?.paired === false) {
				att.last_offered_generation = generation;
				mobile.serializeAttachment(att);
			}
		}
		return true;
	}

	private drainPending(tunnelId: string, tag: string, ws: WebSocket): boolean {
		const buf = this.pending.get(tag);
		if (!buf || buf.frames.length === 0) {
			this.pending.delete(tag);
			return true;
		}
		for (const msg of buf.frames) {
			try {
				ws.send(msg);
			} catch {
				this.pending.delete(tag);
				this.clearAttachLease(tunnelId);
				log({ event: "internal_error", reason: "pending_drain_failed" });
				this.closeTunnel(tunnelId, CLOSE_CODE_INTERNAL_ERROR, "pending_drain_failed");
				return false;
			}
		}
		this.pending.delete(tag);
		return true;
	}

	private closeTunnel(
		tunnelId: string,
		code: number,
		reason: TunnelCloseReason,
		originatingRole?: Attachment["role"],
	): void {
		const homeTag = tagTunnelHome(tunnelId);
		const mobileTag = tagTunnelMobile(tunnelId);
		this.clearAttachLease(tunnelId);
		this.pending.delete(homeTag);
		this.pending.delete(mobileTag);

		const toClose = [...this.ctx.getWebSockets(homeTag), ...this.ctx.getWebSockets(mobileTag)];
		for (const ws of toClose) {
			const att = ws.deserializeAttachment() as Attachment | null;
			if (att && att.role === originatingRole) continue;
			try {
				ws.close(code, reason);
			} catch {}
		}
	}

	private startAttachLease(tunnelId: string, mobile: WebSocket): void {
		if (this.attachLeases.has(tunnelId)) return;
		const handle = setTimeout(
			() => void this.expireAttachLease(tunnelId, mobile, handle),
			ATTACH_LEASE_MS,
		);
		this.attachLeases.set(tunnelId, handle);
	}

	private clearAttachLease(tunnelId: string): void {
		const handle = this.attachLeases.get(tunnelId);
		if (handle !== undefined) clearTimeout(handle);
		this.attachLeases.delete(tunnelId);
	}

	private async expireAttachLease(
		tunnelId: string,
		mobile: WebSocket,
		handle: ReturnType<typeof setTimeout>,
	): Promise<void> {
		await this.ctx.blockConcurrencyWhile(async () => {
			if (this.attachLeases.get(tunnelId) !== handle) return;
			const current = this.ctx
				.getWebSockets(tagTunnelMobile(tunnelId))
				.find((ws) => this.isOfferable(ws));
			const target = current ?? mobile;
			const att = target.deserializeAttachment() as Attachment | null;
			if (!att || att.tunnel_id !== tunnelId || att.paired === true) {
				this.clearAttachLease(tunnelId);
				return;
			}
			this.attachLeases.delete(tunnelId);
			this.pending.delete(tagTunnelHome(tunnelId));
			this.pending.delete(tagTunnelMobile(tunnelId));
			log({ event: "internal_error", reason: "attach_timeout" });
			try {
				target.close(CLOSE_CODE_TRY_AGAIN_LATER, "home attach timeout");
			} catch {}
		});
	}
}

interface InstanceRow {
	entitled_until: number | null;
	revoked_at: number | null;
	service_token_jti: string;
	proof_iat: number | null;
}

function rowEntitled(row: InstanceRow | null): boolean {
	const now = Math.floor(Date.now() / 1000);
	if (!row || row.revoked_at !== null || row.entitled_until === null) return false;
	return row.entitled_until > now;
}

interface PendingBuffer {
	frames: Array<string | ArrayBuffer>;
	bytes: number;
}

function counterFlushThreshold(allowBytes: number): number {
	return Math.min(COUNTER_CHECKPOINT_MAX_BYTES, Math.max(1, Math.floor(allowBytes / 2)));
}

export function freeCounterKey(jti: string): string {
	return `${FREE_COUNTER_PREFIX}${jti}`;
}

function measure(message: string | ArrayBuffer): number {
	return typeof message === "string" ? UTF8_ENCODER.encode(message).byteLength : message.byteLength;
}

// Home routes read the service token from the Authorization header only: a
// token in a URL can end up in access logs along the way. A device dial may
// also present it as `?token=` (proto/tokens.md), because some WebSocket
// clients can't set headers. The query value never reaches our logs.
function extractToken(request: Request, url: URL, allowQuery = false): string | null {
	const header = request.headers.get("authorization") ?? "";
	const m = header.match(/^Bearer\s+(.+)$/i);
	if (m) return m[1].trim();
	if (!allowQuery) return null;
	const q = url.searchParams.get("token");
	return q?.trim() || null;
}

function unauthorizedWithLog(route: string, reason: NonNullable<LogFields["reason"]>): Response {
	log({ event: "unauthorized", route, reason });
	return unauthorizedResponse();
}

function suspendedWithLog(route: string): Response {
	log({ event: "unauthorized", route, reason: "revoked" });
	return suspendedResponse();
}

export function unauthorizedResponse(): Response {
	return new Response("unauthorized", {
		status: 401,
		headers: { "x-close-code": String(CLOSE_CODE_UNAUTHORIZED) },
	});
}

function notEntitledResponse(): Response {
	return new Response("not entitled", {
		status: 402,
		headers: { "x-close-code": String(CLOSE_CODE_NOT_ENTITLED) },
	});
}

function newPair(): { client: WebSocket; server: WebSocket } {
	const pair = new WebSocketPair();
	return { client: pair[0], server: pair[1] };
}

// WS-tag constants. Keep these functions in one place so the tag shape is
// trivially greppable and the cardinality invariants can be audited.
export function tagListen(instanceId: string): string {
	return `listen:${instanceId}`;
}
export function tagWaiting(instanceId: string): string {
	return `waiting_dial:${instanceId}`;
}
export function tagPairWindow(): string {
	return "pair_window";
}
export function tagTunnelHome(tunnelId: string): string {
	return `tunnel_home:${tunnelId}`;
}
export function tagTunnelMobile(tunnelId: string): string {
	return `tunnel_mobile:${tunnelId}`;
}
