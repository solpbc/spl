// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// Test-only Ed25519 signing helper for short-lived external reach credentials
// (`typ: "spl-reach+jwt"`). Never imported by production Worker source.

import {
	MAX_REACH_CREDENTIAL_TTL_SECONDS,
	REACH_CREDENTIAL_TYP,
	REACH_ISSUER,
	base64UrlEncode,
} from "../src/tokens";
import { uuidv7 } from "../src/uuid";

export const DEFAULT_TEST_FP = `sha256:${"b".repeat(64)}`;
export const DEFAULT_TEST_ALLOW = { v: 1 as const, conns: 16, bytes: 10_737_418_240 };

export interface ReachKeypairFixture {
	kid: string;
	publicJwk: Record<string, string>;
	privateJwkRaw: string;
	jwksRaw: string;
}

export async function genReachKeypair(
	kid = "reach-kid-1",
	alg = "EdDSA",
): Promise<ReachKeypairFixture> {
	const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
		"sign",
		"verify",
	])) as CryptoKeyPair;
	const pub = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as unknown as Record<
		string,
		string
	>;
	const priv = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as unknown as Record<
		string,
		string
	>;
	const publicJwk: Record<string, string> = {
		kty: "OKP",
		crv: "Ed25519",
		kid,
		x: pub.x,
		alg,
		use: "sig",
	};
	const privateJwk = { ...publicJwk, d: priv.d };
	return {
		kid,
		publicJwk,
		privateJwkRaw: JSON.stringify(privateJwk),
		jwksRaw: JSON.stringify({ keys: [publicJwk] }),
	};
}

export interface MintReachOptions {
	instance_id: string;
	aud: string;
	ca_fp?: string;
	iss?: string;
	sub?: string;
	scope?: string;
	iat?: number;
	exp?: number;
	ttlSeconds?: number;
	jti?: string;
	allow?: unknown;
	extraClaims?: Record<string, unknown>;
	omitClaims?: string[];
	headerOverrides?: Record<string, unknown>;
	omitHeaderKeys?: string[];
}

export async function mintReachJwt(
	privateJwkRaw: string,
	options: MintReachOptions,
): Promise<{ jwt: string; jti: string; iat: number; exp: number }> {
	const jwk = JSON.parse(privateJwkRaw) as {
		kty: "OKP";
		crv: "Ed25519";
		kid: string;
		x: string;
		d: string;
	};
	const iat = options.iat ?? Math.floor(Date.now() / 1000);
	const ttl = options.ttlSeconds ?? MAX_REACH_CREDENTIAL_TTL_SECONDS;
	const exp = options.exp ?? iat + ttl;
	const jti = options.jti ?? uuidv7();

	const header: Record<string, unknown> = {
		alg: "EdDSA",
		typ: REACH_CREDENTIAL_TYP,
		kid: jwk.kid,
		...(options.headerOverrides ?? {}),
	};
	for (const key of options.omitHeaderKeys ?? []) delete header[key];

	const claims: Record<string, unknown> = {
		iss: options.iss ?? REACH_ISSUER,
		sub: options.sub ?? `home:${options.instance_id}`,
		aud: options.aud,
		scope: options.scope ?? "session.listen",
		instance_id: options.instance_id,
		ca_fp: options.ca_fp ?? DEFAULT_TEST_FP,
		iat,
		exp,
		jti,
		allow: options.allow === undefined ? DEFAULT_TEST_ALLOW : options.allow,
		...(options.extraClaims ?? {}),
	};
	for (const key of options.omitClaims ?? []) delete claims[key];

	const enc = new TextEncoder();
	const headerB64 = base64UrlEncode(enc.encode(JSON.stringify(header)));
	const payloadB64 = base64UrlEncode(enc.encode(JSON.stringify(claims)));
	const signingInput = enc.encode(`${headerB64}.${payloadB64}`);
	const key = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["sign"]);
	const sig = await crypto.subtle.sign("Ed25519", key, signingInput);
	const jwt = `${headerB64}.${payloadB64}.${base64UrlEncode(new Uint8Array(sig))}`;
	return { jwt, jti, iat, exp };
}
