// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// JWT verify + issue for the spl-relay rendezvous layer.
//
// Algorithm: Ed25519 / EdDSA (per proto/tokens.md §algorithm). The mTLS layer
// uses ECDSA-P256 — do not conflate; see AGENTS.md §4.
//
// Relay-minted tokens use `env.SIGNING_JWK` (a single private JWK) and verify
// against `env.JWKS_PUBLIC` indexed by `kid`. External short-lived home reach
// credentials (`iss = "services.solstone.app"`) verify strictly against
// `env.REACH_ISSUER_JWKS` with per-`kid` algorithm pinning; key sets are
// disjoint by `iss`.

import type { Env } from "./env";
import { uuidv7 } from "./uuid";

export const REACH_ISSUER = "services.solstone.app";
export const REACH_CREDENTIAL_TYP = "spl-reach+jwt";
export const MAX_REACH_CREDENTIAL_TTL_SECONDS = 86400;
export const MAX_ALLOW_CONNS = 64;
export const MAX_ALLOW_BYTES = 10_000_000_000_000;

const FP_RE = /^sha256:[0-9a-f]{64}$/;
const REACH_INSTANCE_ID_RE = /^[0-9a-fA-F-]{10,64}$/;
const REACH_JTI_RE = /^[0-9A-Za-z_-]{8,128}$/;

const REACH_HEADER_FIELDS = new Set(["alg", "typ", "kid"]);
const REACH_CLAIM_FIELDS = new Set([
	"iss",
	"sub",
	"aud",
	"scope",
	"instance_id",
	"ca_fp",
	"iat",
	"exp",
	"jti",
	"allow",
]);
const REACH_ALLOW_FIELDS = new Set(["v", "conns", "bytes"]);

export interface TokenClaims {
	iss: string;
	sub: string;
	aud: "spl-relay";
	scope: "session.listen" | "session.dial";
	instance_id: string;
	iat: number;
	exp: number;
	jti: string;
	ver?: 2;
	// service token only
	ca_fp?: string;
	// service token only: minted on a verified possession proof
	pop?: true;
	// device token only
	device_fp?: string;
}

export interface ReachAllowance {
	v: 1;
	conns: number;
	bytes: number;
}

export interface ReachCredentialClaims {
	iss: typeof REACH_ISSUER;
	sub: string;
	aud: string;
	scope: "session.listen";
	instance_id: string;
	ca_fp: string;
	iat: number;
	exp: number;
	jti: string;
	allow: ReachAllowance;
}

export interface VerifyOk {
	ok: true;
	claims: TokenClaims;
}

export interface VerifyReachOk {
	ok: true;
	claims: ReachCredentialClaims;
}

export interface VerifyFail {
	ok: false;
	reason: VerifyFailReason;
}

export type VerifyFailReason =
	| "malformed"
	| "unknown_kid"
	| "bad_algorithm"
	| "bad_signature"
	| "bad_claim"
	| "expired"
	| "issued_future"
	| "too_long_lived"
	| "wrong_audience"
	| "wrong_issuer"
	| "wrong_scope"
	| "jwks_unavailable";

export type VerifyResult = VerifyOk | VerifyFail;
export type VerifyReachResult = VerifyReachOk | VerifyFail;

export type HomeCredentialResult =
	| { ok: true; authMode: "legacy"; claims: TokenClaims }
	| { ok: true; authMode: "free"; claims: ReachCredentialClaims }
	| VerifyFail;

interface VerifyOptions {
	jwksRaw: string | undefined;
	expectedIssuer: string;
	expectedScope: "session.listen" | "session.dial";
	now?: number;
	graceSeconds?: number;
	// Only for recovery-only /token/refresh checks; never use on session admission or minting.
	ignoreExpiry?: boolean;
}

export interface VerifyReachOptions {
	jwksRaw: string | undefined;
	expectedIssuer?: string;
	expectedAudience: string;
	now?: number;
}

// Web Crypto's JWK import type for public Ed25519.
interface PublicJwk {
	kty: string;
	crv?: string;
	kid: string;
	x?: string;
	alg?: string;
	use?: string;
	d?: unknown;
}

interface PrivateJwk {
	kty: "OKP";
	crv: "Ed25519";
	kid: string;
	x: string;
	d: string;
	alg?: "EdDSA";
	use?: "sig";
}

interface JwksEnvelope {
	keys: PublicJwk[];
}

export function isFreeReachConfigured(env: Pick<Env, "ISSUER" | "REACH_ISSUER_JWKS">): boolean {
	if (!env.ISSUER || env.ISSUER === REACH_ISSUER) return false;
	const envelope = parseJwks(env.REACH_ISSUER_JWKS);
	if (!envelope) return false;
	return envelope.keys.some(isUsableReachJwk);
}

export async function verifyHomeCredential(
	token: string,
	env: Pick<Env, "ISSUER" | "JWKS_PUBLIC" | "REACH_ISSUER_JWKS">,
	now?: number,
): Promise<HomeCredentialResult> {
	const parsed = parseUnverifiedJwt(token);
	if (!parsed) return { ok: false, reason: "malformed" };
	const iss = parsed.payload.iss;
	if (typeof iss !== "string" || !iss) return { ok: false, reason: "malformed" };

	if (iss === env.ISSUER) {
		const legacy = await verifyToken(token, {
			jwksRaw: env.JWKS_PUBLIC,
			expectedIssuer: env.ISSUER,
			expectedScope: "session.listen",
			now,
		});
		if (!legacy.ok) return legacy;
		return { ok: true, authMode: "legacy", claims: legacy.claims };
	}

	if (iss === REACH_ISSUER && isFreeReachConfigured(env)) {
		const free = await verifyReachCredential(token, {
			jwksRaw: env.REACH_ISSUER_JWKS,
			expectedIssuer: REACH_ISSUER,
			expectedAudience: env.ISSUER,
			now,
		});
		if (!free.ok) return free;
		return { ok: true, authMode: "free", claims: free.claims };
	}

	return { ok: false, reason: "wrong_issuer" };
}

export async function verifyReachCredential(
	token: string,
	options: VerifyReachOptions,
): Promise<VerifyReachResult> {
	const now = options.now ?? Math.floor(Date.now() / 1000);
	const expectedIssuer = options.expectedIssuer ?? REACH_ISSUER;
	if (!expectedIssuer || expectedIssuer === options.expectedAudience) {
		return { ok: false, reason: "wrong_issuer" };
	}

	const parsed = parseUnverifiedJwt(token);
	if (!parsed) return { ok: false, reason: "malformed" };
	const { headerB64, payloadB64, sigB64, header, payload } = parsed;

	const headerKeys = Object.keys(header);
	if (
		headerKeys.length !== REACH_HEADER_FIELDS.size ||
		headerKeys.some((key) => !REACH_HEADER_FIELDS.has(key)) ||
		header.typ !== REACH_CREDENTIAL_TYP ||
		typeof header.alg !== "string" ||
		!header.alg ||
		typeof header.kid !== "string" ||
		!header.kid
	) {
		return { ok: false, reason: "malformed" };
	}

	const envelope = parseJwks(options.jwksRaw);
	if (!envelope) return { ok: false, reason: "jwks_unavailable" };

	const jwk = envelope.keys.find(
		(candidate) => candidate && typeof candidate === "object" && candidate.kid === header.kid,
	);
	if (!jwk) return { ok: false, reason: "unknown_kid" };

	// Pin verification strictly to the algorithm configured on the `kid` entry,
	// never trusting `header.alg` alone.
	if (typeof jwk.alg !== "string" || !jwk.alg || jwk.alg !== header.alg) {
		return { ok: false, reason: "bad_algorithm" };
	}
	if (jwk.alg !== "EdDSA") {
		return { ok: false, reason: "bad_algorithm" };
	}
	if (
		jwk.kty !== "OKP" ||
		jwk.crv !== "Ed25519" ||
		typeof jwk.x !== "string" ||
		!jwk.x ||
		"d" in jwk
	) {
		return { ok: false, reason: "bad_algorithm" };
	}

	const key = await importPublic(jwk);
	if (!key) return { ok: false, reason: "bad_signature" };

	const signed = utf8Encode(`${headerB64}.${payloadB64}`);
	let valid = false;
	try {
		valid = await crypto.subtle.verify("Ed25519", key, base64UrlDecode(sigB64), signed);
	} catch {
		return { ok: false, reason: "bad_signature" };
	}
	if (!valid) return { ok: false, reason: "bad_signature" };

	if (payload.iss !== expectedIssuer) return { ok: false, reason: "wrong_issuer" };
	if (payload.aud !== options.expectedAudience) return { ok: false, reason: "wrong_audience" };
	if (payload.scope !== "session.listen") return { ok: false, reason: "wrong_scope" };

	const claimKeys = Object.keys(payload);
	if (
		claimKeys.length !== REACH_CLAIM_FIELDS.size ||
		claimKeys.some((key) => !REACH_CLAIM_FIELDS.has(key))
	) {
		return { ok: false, reason: "bad_claim" };
	}

	if (typeof payload.iat !== "number" || !Number.isSafeInteger(payload.iat) || payload.iat <= 0) {
		return { ok: false, reason: "bad_claim" };
	}
	if (payload.iat > now + 60) return { ok: false, reason: "issued_future" };

	if (typeof payload.exp !== "number" || !Number.isSafeInteger(payload.exp)) {
		return { ok: false, reason: "bad_claim" };
	}
	if (payload.exp <= now) return { ok: false, reason: "expired" };
	if (payload.exp <= payload.iat) return { ok: false, reason: "bad_claim" };
	if (payload.exp - payload.iat > MAX_REACH_CREDENTIAL_TTL_SECONDS) {
		return { ok: false, reason: "too_long_lived" };
	}

	if (typeof payload.instance_id !== "string" || !REACH_INSTANCE_ID_RE.test(payload.instance_id)) {
		return { ok: false, reason: "bad_claim" };
	}
	if (payload.sub !== `home:${payload.instance_id}`) {
		return { ok: false, reason: "bad_claim" };
	}
	if (typeof payload.ca_fp !== "string" || !FP_RE.test(payload.ca_fp)) {
		return { ok: false, reason: "bad_claim" };
	}
	if (typeof payload.jti !== "string" || !REACH_JTI_RE.test(payload.jti)) {
		return { ok: false, reason: "bad_claim" };
	}

	const allow = parseReachAllowance(payload.allow);
	if (!allow) return { ok: false, reason: "bad_claim" };

	return {
		ok: true,
		claims: {
			iss: REACH_ISSUER,
			sub: payload.sub,
			aud: payload.aud,
			scope: "session.listen",
			instance_id: payload.instance_id,
			ca_fp: payload.ca_fp,
			iat: payload.iat,
			exp: payload.exp,
			jti: payload.jti,
			allow,
		},
	};
}

export async function verifyToken(token: string, options: VerifyOptions): Promise<VerifyResult> {
	const now = options.now ?? Math.floor(Date.now() / 1000);

	const parsed = parseUnverifiedJwt(token);
	if (!parsed) return { ok: false, reason: "malformed" };
	const { headerB64, payloadB64, sigB64, header, payload } = parsed;
	const claims = payload as unknown as TokenClaims;

	if (header.alg !== "EdDSA" || typeof header.kid !== "string" || !header.kid) {
		return { ok: false, reason: "malformed" };
	}

	const envelope = parseJwks(options.jwksRaw);
	if (!envelope) {
		return { ok: false, reason: "jwks_unavailable" };
	}

	const jwk = envelope.keys.find((k) => k && typeof k === "object" && k.kid === header.kid);
	if (!jwk) {
		return { ok: false, reason: "unknown_kid" };
	}

	const key = await importPublic(jwk);
	if (!key) return { ok: false, reason: "bad_signature" };

	const signed = utf8Encode(`${headerB64}.${payloadB64}`);
	let valid = false;
	try {
		valid = await crypto.subtle.verify("Ed25519", key, base64UrlDecode(sigB64), signed);
	} catch {
		return { ok: false, reason: "bad_signature" };
	}
	if (!valid) {
		return { ok: false, reason: "bad_signature" };
	}

	if (claims.aud !== "spl-relay") return { ok: false, reason: "wrong_audience" };
	if (claims.iss !== options.expectedIssuer) return { ok: false, reason: "wrong_issuer" };
	if (claims.scope !== options.expectedScope) return { ok: false, reason: "wrong_scope" };
	const graceSeconds = options.graceSeconds ?? 0;
	if (!Number.isSafeInteger(claims.exp)) return { ok: false, reason: "expired" };
	if (!options.ignoreExpiry && claims.exp + graceSeconds <= now) {
		return { ok: false, reason: "expired" };
	}
	if (!Number.isSafeInteger(claims.iat) || claims.iat > now + 60)
		return { ok: false, reason: "issued_future" };
	if (
		typeof claims.sub !== "string" ||
		!claims.sub ||
		typeof claims.instance_id !== "string" ||
		!claims.instance_id ||
		typeof claims.jti !== "string" ||
		!claims.jti
	)
		return { ok: false, reason: "bad_claim" };
	if (claims.ver !== undefined && claims.ver !== 2) return { ok: false, reason: "bad_claim" };
	switch (options.expectedScope) {
		case "session.listen":
			if (claims.ver !== undefined || !claims.sub.startsWith("home:"))
				return { ok: false, reason: "bad_claim" };
			if (typeof claims.ca_fp !== "string" || !FP_RE.test(claims.ca_fp))
				return { ok: false, reason: "bad_claim" };
			break;
		case "session.dial":
			if (claims.ver === 2) {
				const fields = new Set([
					"iss",
					"sub",
					"aud",
					"scope",
					"ver",
					"instance_id",
					"iat",
					"exp",
					"jti",
				]);
				if (
					claims.sub !== `instance:${claims.instance_id}` ||
					claims.exp <= claims.iat ||
					Object.keys(claims).some((field) => !fields.has(field))
				)
					return { ok: false, reason: "bad_claim" };
				break;
			}
			if (!claims.sub.startsWith("device:")) return { ok: false, reason: "bad_claim" };
			if (typeof claims.device_fp !== "string" || !FP_RE.test(claims.device_fp))
				return { ok: false, reason: "bad_claim" };
			break;
	}

	return { ok: true, claims };
}

// Token minting — called ONLY from control-plane HTTPS handlers:
// the `/enroll/*` and `/token/*` Worker handlers, never from a WebSocket upgrade path.
export interface MintServiceTokenInput {
	instance_id: string;
	ca_fp: string;
	issuer: string;
	ttlSeconds: number;
	now?: number;
	// The caller verified a possession proof for this mint.
	proven?: boolean;
}

export interface MintDeviceTokenInput {
	instance_id: string;
	device_id: string;
	device_fp: string;
	issuer: string;
	ttlSeconds: number;
	now?: number;
	jti?: string;
}

export interface MintedToken {
	jwt: string;
	jti: string;
	iat: number;
	exp: number;
}

export async function mintServiceToken(
	signingJwkRaw: string,
	input: MintServiceTokenInput,
): Promise<MintedToken> {
	const now = input.now ?? Math.floor(Date.now() / 1000);
	const jti = uuidv7();
	const exp = now + input.ttlSeconds;

	const claims: TokenClaims = {
		iss: input.issuer,
		sub: `home:${input.instance_id}`,
		aud: "spl-relay",
		scope: "session.listen",
		instance_id: input.instance_id,
		ca_fp: input.ca_fp,
		iat: now,
		exp,
		jti,
		...(input.proven ? { pop: true as const } : {}),
	};

	const jwt = await sign(signingJwkRaw, claims);
	return { jwt, jti, iat: now, exp };
}

export async function mintDeviceToken(
	signingJwkRaw: string,
	input: MintDeviceTokenInput,
): Promise<MintedToken> {
	const now = input.now ?? Math.floor(Date.now() / 1000);
	const jti = input.jti ?? uuidv7();
	const exp = now + input.ttlSeconds;

	const claims: TokenClaims = {
		iss: input.issuer,
		sub: `device:${input.device_id}`,
		aud: "spl-relay",
		scope: "session.dial",
		instance_id: input.instance_id,
		device_fp: input.device_fp,
		iat: now,
		exp,
		jti,
	};

	const jwt = await sign(signingJwkRaw, claims);
	return { jwt, jti, iat: now, exp };
}

export async function mintInstanceToken(
	signingJwkRaw: string,
	input: Omit<MintDeviceTokenInput, "device_id" | "device_fp">,
): Promise<MintedToken> {
	const now = input.now ?? Math.floor(Date.now() / 1000);
	const jti = input.jti ?? uuidv7();
	const exp = now + input.ttlSeconds;
	const claims: TokenClaims = {
		iss: input.issuer,
		sub: `instance:${input.instance_id}`,
		aud: "spl-relay",
		scope: "session.dial",
		ver: 2,
		instance_id: input.instance_id,
		iat: now,
		exp,
		jti,
	};
	return { jwt: await sign(signingJwkRaw, claims), jti, iat: now, exp };
}

async function sign(signingJwkRaw: string, claims: TokenClaims): Promise<string> {
	const jwk = JSON.parse(signingJwkRaw) as PrivateJwk;
	if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || !jwk.d || !jwk.kid) {
		throw new Error("signing JWK has unexpected shape");
	}

	const header = { alg: "EdDSA", typ: "JWT", kid: jwk.kid };
	const headerB64 = base64UrlEncode(utf8Encode(JSON.stringify(header)));
	const payloadB64 = base64UrlEncode(utf8Encode(JSON.stringify(claims)));
	const signing = utf8Encode(`${headerB64}.${payloadB64}`);

	const key = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["sign"]);
	const sig = await crypto.subtle.sign("Ed25519", key, signing);
	const sigB64 = base64UrlEncode(new Uint8Array(sig));
	return `${headerB64}.${payloadB64}.${sigB64}`;
}

async function importPublic(jwk: PublicJwk): Promise<CryptoKey | null> {
	if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string" || !jwk.x) {
		return null;
	}
	try {
		// Web Crypto requires stripping private fields even if a caller supplied
		// them; we copy only the public key coordinates here.
		return await crypto.subtle.importKey(
			"jwk",
			{ kty: "OKP", crv: "Ed25519", x: jwk.x },
			{ name: "Ed25519" },
			false,
			["verify"],
		);
	} catch {
		return null;
	}
}

function parseUnverifiedJwt(token: string): {
	headerB64: string;
	payloadB64: string;
	sigB64: string;
	header: Record<string, unknown>;
	payload: Record<string, unknown>;
} | null {
	const parts = token.split(".");
	if (parts.length !== 3) return null;
	const [headerB64, payloadB64, sigB64] = parts;
	if (!headerB64 || !payloadB64 || !sigB64) return null;
	let header: unknown;
	let payload: unknown;
	try {
		header = JSON.parse(utf8Decode(base64UrlDecode(headerB64)));
		payload = JSON.parse(utf8Decode(base64UrlDecode(payloadB64)));
	} catch {
		return null;
	}
	if (!isPlainObject(header) || !isPlainObject(payload)) return null;
	return { headerB64, payloadB64, sigB64, header, payload };
}

function parseReachAllowance(value: unknown): ReachAllowance | null {
	if (!isPlainObject(value)) return null;
	const keys = Object.keys(value);
	if (keys.length !== REACH_ALLOW_FIELDS.size || keys.some((k) => !REACH_ALLOW_FIELDS.has(k))) {
		return null;
	}
	const { v, conns, bytes } = value;
	if (v !== 1) return null;
	if (
		typeof conns !== "number" ||
		!Number.isSafeInteger(conns) ||
		conns < 1 ||
		conns > MAX_ALLOW_CONNS
	) {
		return null;
	}
	if (
		typeof bytes !== "number" ||
		!Number.isSafeInteger(bytes) ||
		bytes < 1 ||
		bytes > MAX_ALLOW_BYTES
	) {
		return null;
	}
	return { v: 1, conns, bytes };
}

function isUsableReachJwk(jwk: unknown): boolean {
	if (!isPlainObject(jwk)) return false;
	return (
		jwk.kty === "OKP" &&
		jwk.crv === "Ed25519" &&
		jwk.alg === "EdDSA" &&
		typeof jwk.kid === "string" &&
		jwk.kid.length > 0 &&
		typeof jwk.x === "string" &&
		jwk.x.length > 0 &&
		!("d" in jwk)
	);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseJwks(raw: string | undefined): JwksEnvelope | null {
	if (!raw) return null;
	try {
		const parsed = JSON.parse(raw) as JwksEnvelope;
		if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.keys)) return null;
		return parsed;
	} catch {
		return null;
	}
}

// base64url helpers — RFC 4648 §5.
export function base64UrlEncode(bytes: Uint8Array): string {
	let binary = "";
	for (const b of bytes) binary += String.fromCharCode(b);
	const b64 = btoa(binary);
	return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(s: string): Uint8Array {
	const pad = s.length % 4 === 2 ? "==" : s.length % 4 === 3 ? "=" : "";
	const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + pad;
	const binary = atob(b64);
	const out = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
	return out;
}

function utf8Encode(s: string): Uint8Array {
	return new TextEncoder().encode(s);
}

export function utf8Decode(bytes: Uint8Array): string {
	return new TextDecoder("utf-8").decode(bytes);
}
