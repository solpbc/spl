// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import { existsSync } from "node:fs";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

// Free-reach allowance-enforcement integration tests run under a dedicated
// config with SPL_ALLOWANCE_ENFORCED="true" at Worker/DO binding load time.

if (process.platform === "linux" && existsSync("/dev/shm")) process.env.TMPDIR = "/dev/shm";

const relayKeys = await genEd25519Keypair("relay-kid-1");
const reachKey1 = await genEd25519Keypair("reach-kid-1");

export default defineConfig({
	plugins: [
		cloudflareTest({
			main: "./src/index.ts",
			remoteBindings: false,
			miniflare: {
				compatibilityDate: "2026-04-01",
				compatibilityFlags: ["nodejs_compat"],
				durableObjects: { INSTANCE: { className: "InstanceDO", useSQLite: true } },
				d1Databases: ["DB"],
				bindings: {
					ENVIRONMENT: "test",
					ISSUER: "spl.test",
					SIGNING_JWK: relayKeys.privateJwkRaw,
					JWKS_PUBLIC: JSON.stringify({ keys: [relayKeys.publicJwk] }),
					REACH_ISSUER_JWKS: JSON.stringify({ keys: [reachKey1.publicJwk] }),
					TEST_REACH_SIGNING_JWK_1: reachKey1.privateJwkRaw,
					GRANT_SECRET: "test-grant-secret",
					ENTITLEMENT_REQUIRED: "true",
					PRESENCE_HOLD_ENABLED: "true",
					SPL_ALLOWANCE_ENFORCED: "true",
				},
			},
		}),
	],
	test: {
		include: ["test-integration/**/*.enforced.test.ts"],
	},
});

async function genEd25519Keypair(kid: string): Promise<{
	publicJwk: Record<string, string>;
	privateJwkRaw: string;
}> {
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
	const publicJwk = {
		kty: "OKP",
		crv: "Ed25519",
		kid,
		x: pub.x,
		alg: "EdDSA",
		use: "sig",
	};
	const privateJwk = { ...publicJwk, d: priv.d };
	return {
		publicJwk,
		privateJwkRaw: JSON.stringify(privateJwk),
	};
}
