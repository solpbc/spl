// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

// Independent rowless-safe operator suspension for spl-relay.
//
// Suspension applies equally to rowless free-path homes and legacy enrolled
// instances, takes precedence over any credential or entitlement, and closes
// live listeners, tunnels, waiting dials, and open pair windows immediately.

import { INSTANCE_ID_RE, hasValidBearer } from "./entitlement";
import type { Env } from "./env";
import { json, readJson } from "./http";
import type { InstanceDO } from "./instance-do";
import { log } from "./logging";

const SUSPENSION_ROUTE = "/admin/suspension";
const MAX_SUSPENSION_BYTES = 2 * 1024;
const SUSPENSION_FIELDS = new Set(["instance_id", "suspended"]);

interface SuspensionBody {
	instance_id?: unknown;
	suspended?: unknown;
}

export async function isInstanceRevoked(db: D1Database, instanceId: string): Promise<boolean> {
	const row = await db
		.prepare(
			"SELECT (SELECT revoked_at FROM revoked_instances WHERE instance_id = ?) AS suspended_at, (SELECT revoked_at FROM instances WHERE instance_id = ?) AS legacy_revoked_at",
		)
		.bind(instanceId, instanceId)
		.first<{ suspended_at: number | null; legacy_revoked_at: number | null }>();
	return row !== null && (row.suspended_at !== null || row.legacy_revoked_at !== null);
}

export function suspendedResponse(): Response {
	return new Response("instance suspended", {
		status: 403,
		headers: { "x-close-code": "4401" },
	});
}

export async function handleSetSuspension(request: Request, env: Env): Promise<Response> {
	if (!env.GRANT_SECRET) return json({ error: "relay not provisioned" }, 503);

	if (!hasValidBearer(request, env.GRANT_SECRET, env.GRANT_SECRET_PREVIOUS)) {
		log({ event: "unauthorized", route: SUSPENSION_ROUTE, reason: "bad_bearer" });
		return json({ error: "unauthorized" }, 401);
	}

	const read = await readJson<SuspensionBody>(request, MAX_SUSPENSION_BYTES);
	if (!read.ok) return json({ error: "bad request" }, 400);

	const body = read.value;
	if (
		typeof body !== "object" ||
		body === null ||
		Array.isArray(body) ||
		Object.keys(body).length !== SUSPENSION_FIELDS.size ||
		Object.keys(body).some((key) => !SUSPENSION_FIELDS.has(key))
	) {
		return json({ error: "bad request" }, 400);
	}
	if (typeof body.instance_id !== "string" || !INSTANCE_ID_RE.test(body.instance_id)) {
		return json({ error: "bad instance_id" }, 400);
	}
	if (typeof body.suspended !== "boolean") {
		return json({ error: "bad suspended" }, 400);
	}

	const instanceId = body.instance_id;
	if (body.suspended) {
		const now = Math.floor(Date.now() / 1000);
		// Keep operator suspension strictly in `revoked_instances` so an
		// independent pre-existing legacy `instances.revoked_at` is never
		// overwritten on suspend or cleared on unsuspend.
		await env.DB.prepare(
			"INSERT INTO revoked_instances (instance_id, revoked_at) VALUES (?, ?) ON CONFLICT(instance_id) DO UPDATE SET revoked_at = excluded.revoked_at",
		)
			.bind(instanceId, now)
			.run();

		try {
			const namespace = env.INSTANCE as unknown as DurableObjectNamespace<InstanceDO>;
			const stub = namespace.get(namespace.idFromName(instanceId));
			await stub.closeRevoked(instanceId);
		} catch {
			log({ event: "internal_error", route: SUSPENSION_ROUTE, reason: "revoked" });
			return json({ error: "suspension saved; active close retry required" }, 503);
		}

		return json({ ok: true, suspended: true });
	}

	await env.DB.prepare("DELETE FROM revoked_instances WHERE instance_id = ?")
		.bind(instanceId)
		.run();
	const stillRevoked = await isInstanceRevoked(env.DB, instanceId);

	return json({ ok: true, suspended: stillRevoked });
}

export async function handleShowSuspension(
	request: Request,
	env: Env,
	id: string,
): Promise<Response> {
	if (!env.GRANT_SECRET) return json({ error: "relay not provisioned" }, 503);

	if (!hasValidBearer(request, env.GRANT_SECRET, env.GRANT_SECRET_PREVIOUS)) {
		log({ event: "unauthorized", route: SUSPENSION_ROUTE, reason: "bad_bearer" });
		return json({ error: "unauthorized" }, 401);
	}

	if (!INSTANCE_ID_RE.test(id)) return json({ error: "bad instance_id" }, 400);

	const row = await env.DB.prepare(
		"SELECT (SELECT revoked_at FROM revoked_instances WHERE instance_id = ?) AS suspended_at, (SELECT revoked_at FROM instances WHERE instance_id = ?) AS legacy_revoked_at",
	)
		.bind(id, id)
		.first<{ suspended_at: number | null; legacy_revoked_at: number | null }>();

	const revokedAt = row?.legacy_revoked_at ?? row?.suspended_at ?? null;
	return json({
		instance_id: id,
		suspended: revokedAt !== null,
		revoked_at: revokedAt,
	});
}
