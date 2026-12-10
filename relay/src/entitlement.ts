// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// Admin grant intake for the opt-in session entitlement gate.

import type { Env } from "./env";
import { json, readJson } from "./http";
import type { InstanceDO } from "./instance-do";
import { log } from "./logging";

const ROUTE = "/admin/entitlement";
const INSTANCES_ROUTE = "/admin/instances";
const MAX_ENTITLEMENT_BYTES = 2 * 1024;
const INSTANCE_COLUMNS =
	"i.instance_id, i.ca_fp, i.created_at, i.rotated_at, COALESCE(i.revoked_at, r.revoked_at) AS revoked_at, i.entitled_until";
export const INSTANCE_ID_RE = /^[0-9a-fA-F-]{10,64}$/;

interface EntitlementBody {
	instance_id?: string;
	entitled_until?: number | null;
}

interface InstanceRow {
	instance_id: string;
	ca_fp: string;
	created_at: number;
	rotated_at: number | null;
	revoked_at: number | null;
	entitled_until: number | null;
}

type ResolvedEntitlement = { ok: true; entitledUntil: number | null } | { ok: false };

export async function handleSetEntitlement(request: Request, env: Env): Promise<Response> {
	if (!env.GRANT_SECRET) return json({ error: "relay not provisioned" }, 503);

	if (!hasValidBearer(request, env.GRANT_SECRET, env.GRANT_SECRET_PREVIOUS)) {
		log({ event: "unauthorized", route: ROUTE, reason: "bad_bearer" });
		return json({ error: "unauthorized" }, 401);
	}

	const read = await readJson<EntitlementBody>(request, MAX_ENTITLEMENT_BYTES);
	if (!read.ok) return json({ error: "bad request" }, 400);

	const body = read.value;
	if (
		typeof body !== "object" ||
		body === null ||
		!body.instance_id ||
		!INSTANCE_ID_RE.test(body.instance_id)
	) {
		return json({ error: "bad instance_id" }, 400);
	}

	const resolved = resolveEntitlement(body.entitled_until);
	if (!resolved.ok) return json({ error: "bad entitled_until" }, 400);

	const result = await env.DB.prepare(
		"UPDATE instances SET entitled_until = ? WHERE instance_id = ?",
	)
		.bind(resolved.entitledUntil, body.instance_id)
		.run();
	if (result.meta.changes === 0) {
		// Grant-before-enroll race: no instances row exists yet (the account
		// worker can grant before the home enrolls; the comp/scout path never
		// re-pushes). Hold the grant in pending_grants and claim it on enroll
		// instead of dropping it as 404. A revoke just clears any held grant.
		if (resolved.entitledUntil === null) {
			await env.DB.prepare("DELETE FROM pending_grants WHERE instance_id = ?")
				.bind(body.instance_id)
				.run();

			return json({ ok: true });
		}
		const now = Math.floor(Date.now() / 1000);
		await env.DB.prepare(
			"INSERT INTO pending_grants (instance_id, entitled_until, updated_at) VALUES (?, ?, ?) ON CONFLICT(instance_id) DO UPDATE SET entitled_until = excluded.entitled_until, updated_at = excluded.updated_at",
		)
			.bind(body.instance_id, resolved.entitledUntil, now)
			.run();

		return json({ ok: true, pending: true });
	}

	const now = Math.floor(Date.now() / 1000);
	if (resolved.entitledUntil === null || resolved.entitledUntil <= now) {
		const namespace = env.INSTANCE as unknown as DurableObjectNamespace<InstanceDO>;
		const stub = namespace.get(namespace.idFromName(body.instance_id));
		await stub.closeUnentitled(body.instance_id);
	}

	return json({ ok: true });
}

export async function handleListInstances(request: Request, env: Env): Promise<Response> {
	if (!env.GRANT_SECRET) return json({ error: "relay not provisioned" }, 503);

	if (!hasValidBearer(request, env.GRANT_SECRET, env.GRANT_SECRET_PREVIOUS)) {
		log({ event: "unauthorized", route: INSTANCES_ROUTE, reason: "bad_bearer" });
		return json({ error: "unauthorized" }, 401);
	}

	const now = Math.floor(Date.now() / 1000);
	const { results } = await env.DB.prepare(
		`SELECT ${INSTANCE_COLUMNS} FROM instances i LEFT JOIN revoked_instances r ON r.instance_id = i.instance_id ORDER BY i.created_at DESC`,
	).all<InstanceRow>();
	const instances = results.map((r) => toInstanceView(r, now));

	return json({ instances });
}

export async function handleShowInstance(
	request: Request,
	env: Env,
	id: string,
): Promise<Response> {
	if (!env.GRANT_SECRET) return json({ error: "relay not provisioned" }, 503);

	if (!hasValidBearer(request, env.GRANT_SECRET, env.GRANT_SECRET_PREVIOUS)) {
		log({ event: "unauthorized", route: INSTANCES_ROUTE, reason: "bad_bearer" });
		return json({ error: "unauthorized" }, 401);
	}

	if (!INSTANCE_ID_RE.test(id)) return json({ error: "bad instance_id" }, 400);

	const row = await env.DB.prepare(
		`SELECT ${INSTANCE_COLUMNS} FROM instances i LEFT JOIN revoked_instances r ON r.instance_id = i.instance_id WHERE i.instance_id = ?`,
	)
		.bind(id)
		.first<InstanceRow>();
	if (!row) return json({ error: "unknown instance_id" }, 404);

	return json(toInstanceView(row, Math.floor(Date.now() / 1000)));
}

export function hasValidBearer(request: Request, secret: string, previousSecret?: string): boolean {
	const header = request.headers.get("authorization") ?? "";
	const match = header.match(/^Bearer\s+(.+)$/i);
	if (!match) return false;

	const encoder = new TextEncoder();
	const supplied = encoder.encode(match[1].trim());
	const matches = (candidate: string): boolean => {
		if (!candidate) return false;
		const expected = encoder.encode(candidate);
		if (supplied.byteLength !== expected.byteLength) return false;
		return crypto.subtle.timingSafeEqual(supplied, expected);
	};
	const currentMatches = matches(secret);
	const previousMatches = matches(previousSecret ?? "");
	return currentMatches || previousMatches;
}

function toInstanceView(row: InstanceRow, now: number) {
	const entitled =
		row.revoked_at === null && row.entitled_until !== null && row.entitled_until > now;
	return { ...row, entitled };
}

function resolveEntitlement(value: unknown): ResolvedEntitlement {
	if (value === undefined || value === null) return { ok: true, entitledUntil: null };
	if (typeof value !== "number" || !Number.isFinite(value)) return { ok: false };
	if (value <= 0) return { ok: true, entitledUntil: null };
	return { ok: true, entitledUntil: Math.floor(value) };
}
