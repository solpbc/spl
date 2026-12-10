# spl-relay

The Cloudflare Worker + Durable Object that relays opaque bytes between two paired endpoints.

`spl-relay` is the hosted server component of spl. sol pbc runs it at the canonical endpoint `https://link.solstone.app`; you can run your own against a clean Cloudflare account by following the steps below. That self-host path is first-class — we ship `spl-relay` with the same trust claim as the hosted relay because *the code is the claim*.

## status

MVP build — Worker + Durable Object implement the full v1 protocol surface:

- `/enroll/home` and `/enroll/device` control-plane endpoints with Ed25519 JWT issuance and ES256 home-attestation verification (see [`../proto/tokens.md`](../proto/tokens.md))
- `/session/listen`, `/session/dial`, `/tunnel/<id>` WebSocket routes with JWT verify, WS-tag cardinality, and 16 MiB pending-buffer cap with 1009 close on overflow
- `/.well-known/jwks.json` transparency mirror
- `/internal/deletion/purge` and `/internal/deletion/purge/confirm` service-to-service owner-purge v1 controls, separately bearer- and HMAC-authenticated; they retain no portal-owner association. Before a first receipt binds or deletes anything, the relay asks the operator's account portal, over the optional `ORIGINATOR` service binding, whether the portal originated that purge, and refuses with `409` one it did not. A relay without `ORIGINATOR` skips the check.
- `/admin/suspension` and `/admin/suspension/<id>` bearer-authenticated operator suspension controls that work independently of legacy D1 `instances` rows and immediately close active listeners, tunnels, and pairing windows
- Optional short-lived external home credential admission (`REACH_ISSUER_JWKS`, dark/off when unset) with per-`kid` algorithm pinning, per-issuance DO counters (enforcement off by default via `SPL_ALLOWANCE_ENFORCED`), and alarm-driven active-storage expiry
- D1 schema (`migrations/`) for instance admission, entitlement, operator suspension and bounded purge receipts — no payload bytes, ever
- Blind forwarding: the DO holds `ArrayBuffer`s and forwards them without parsing; no code path reads a relayed frame

**Endpoint implementations live in their own repositories** — see the root README's implementations table. This repository holds the protocol and the relay only.

## what it is

A Cloudflare Worker (TypeScript) that routes `/session/listen`, `/session/dial`, and `/tunnel/<id>` WebSocket upgrades into an `InstanceDO` Durable Object. The DO pairs a home-side listen WS with a mobile-side dial WS and forwards opaque frames between them. It does not parse application frames. It buffers frames only while the peer attaches, and discards that buffer on delivery or disconnect. It keeps connection state for routing, including hibernating socket attachments, but no device roster or session history.

See [`../README.md`](../README.md#architecture) for the diagram and [`../AGENTS.md`](../AGENTS.md) §3 for the invariants this component must preserve.

## prerequisites

- **bun 1.2+** — the toolchain for this component (install, typecheck, lint, test, local dev). The relay runs `bun install` rather than `npm install`: bun's installer cleanly resolves the platform-prebuilt native binaries that wrangler/miniflare pull in transitively, where npm currently falls back to a broken source build on modern hosts.
- **wrangler 4+** installed **globally** for any operation that touches a real CF account (`bun add -g wrangler`). The project-local wrangler (`bun run wrangler`) is acceptable for local Miniflare dev only; do not use it for deploy or for any command that needs your OAuth session (R2, D1, secret put, tail).
- A Cloudflare account (free tier is fine for local development; production needs Workers Paid, ~$5/mo)

## install

```sh
make install
```

## develop

```sh
make dev
```

Runs the Worker under Miniflare. No CF account required. Secrets can be set in a gitignored `.dev.vars` file at this component root (`HOME_TOKEN=...`, `MOBILE_TOKEN=...`).

## test

```sh
make test
```

Two suites, both run via `bun run test` (vitest, driven by bun). Unit tests (`test/`) cover the pure crypto helpers — JWT verify/mint, attestation verify, fingerprinting. Integration tests (`test-integration/`, `@cloudflare/vitest-plugin`) spin up the real Worker under Miniflare with D1 and InstanceDO bindings and exercise the full request path, WebSocket pairing, cardinality enforcement, and pending-buffer overflow.

A fresh Ed25519 signing keypair is minted at config-load time in `vitest.workers.config.ts`; no keys are committed. Full CI (`make ci`) runs typecheck + biome + both suites.

## deploy

Production deploys are manual and run by an authenticated sol pbc operator from their local machine:

```sh
wrangler deploy --env production
```

`make deploy` runs the same command. The operator must have run `wrangler login` at least once. Do not run the project-local wrangler (`bun run wrangler` / `npx wrangler`) for this — it loses the authenticated OAuth session and has been observed to cause R2/D1 visibility bugs.

Keep production deploys infrequent. Deploy when the change is worth interrupting an active transfer. Hibernating sockets can survive an update. If a busy tunnel drops, the journal and client must reconnect according to the [session retry rules](../proto/session.md#reconnect-semantics). Before resuming a resumable import upload, the client must ask the journal for its current upload offset and continue from there. See [deployment behavior](../proto/session.md#deploy-disconnect).

### account context — `account_id`

The checked-in `wrangler.toml` deliberately contains **no `account_id`**. This avoids two problems: leaking sol pbc's CF account identifier into a public repo, and inviting paste errors from self-hosters who would otherwise have to remember to delete a line before deploying.

`wrangler` resolves the account context from one of three sources, checked in this order. Pick whichever fits your environment:

1. **OAuth session (recommended).** Run `wrangler login` once on this workstation. wrangler stores account context in `~/.wrangler/config/` (outside the repo) and uses it for every subsequent invocation. If the session is bound to a single CF account, you're done; if it's bound to multiple, wrangler will prompt the first time and remember.
2. **Environment variable.** Export `CLOUDFLARE_ACCOUNT_ID=<your-account-id>` in your shell profile, or set it in a local `.env.local` (gitignored) and source it before deploying.
3. **Per-invocation flag.** Pass `--account-id=<your-account-id>` on every `wrangler deploy`. Verbose, but explicit.

For sol pbc operators: option 1 is the standard.

For self-hosters: any of the three is fine. Option 1 is the cleanest and matches the way wrangler is designed to work.

Do **not** edit `wrangler.toml` to add an `account_id` line. The pattern is: the checked-in config has no account binding; the invocation context supplies it.

## secrets

Never commit a secret. For production:

```sh
# Private Ed25519 signing JWK (the private half used to mint service/device
# tokens). Pipe it from the keypair file, or run the command bare and paste at
# the prompt. Never pass it as an argument — that records the root of trust in
# your shell history:
jq -c .privateKey ~/.spl/signing-keypair.json | wrangler secret put SIGNING_JWK --env production

# Public JWKS envelope (JSON; the public half the Worker verifies against —
# supports multi-key rotation via kid). Not secret:
echo "$JWKS_ENVELOPE_JSON" | wrangler secret put JWKS_PUBLIC --env production

# Dedicated portal-to-relay bearer credential for canonical owner-purge v1.
# This retains the existing credential pending cross-service confirmation.
# Enter it at the prompt; never put it in shell history:
wrangler secret put PURGE_SECRET --env production

# Retained owner-purge v1 HMAC keys. Enter each at the prompt; never put either
# value in shell history. Both versions are required while v1 accepts them.
wrangler secret put OWNER_PURGE_HMAC_KEY_V1 --env production
wrangler secret put OWNER_PURGE_HMAC_KEY_V2 --env production
```

Read in the Worker via `env.SIGNING_JWK`, `env.JWKS_PUBLIC`, `env.PURGE_SECRET`, `env.OWNER_PURGE_HMAC_KEY_V1`, and `env.OWNER_PURGE_HMAC_KEY_V2`. The private signing key is the root of trust for relay JWTs; see [`../docs/signing-keys.md`](../docs/signing-keys.md) for its lifecycle (generation, rotation, compromise response).

Run `bun run gen-key` to mint a self-host keypair — it writes to `~/.spl/signing-keypair.json` with mode 0600 and prints the exact `wrangler secret put` commands.

## configuration

`wrangler.toml` is checked in and contains no secrets. The top-level block is a dev-only placeholder; `[env.production]` is sol pbc's hosted deploy target. It deploys Worker `spl-relay`, D1 database `spl-relay`, and custom domain `link.solstone.app`. Fill in the target env's `database_id` (from `wrangler d1 create ...`) before deploying your own copy. Signing keys and tokens are secrets, provisioned via `wrangler secret put`.

⚠ `[env.production]` also sets `ENTITLEMENT_REQUIRED = "true"`, and `make deploy` above uses `--env production`. With it on, `/session/listen` and `/session/dial` answer `402` for any instance without a live grant; pairing is not gated. A self-host that wants the gate off has to clear the variable in its own copy.

## logging policy

Successful enrollment, refresh, session activity, owner purges and forwarded frames produce no application logs. Errors use fixed event/reason/route classifications, without identifiers, traffic sizes, durations, payloads or credentials. Workers Logs persistence, invocation logs and traces are disabled. This configuration does not remove older provider-retained copies or hide routing, addresses and traffic patterns from the network.

Upgrading an existing relay requires the enrollment drain before migration 0011; follow [the token migration procedure](../proto/tokens.md#stateless-enrollment-transition).

⚠ **Apply migration 0012 before deploying the Worker that reads it.** That Worker names `instances.proof_iat` on every enroll, listen, pair-window and `/token/access` call, so deployed first it refuses all of them until the column exists. The Worker before it never names the column, so migrating first is safe: `CI=true wrangler d1 migrations apply <db> --remote --env production`, then `make deploy`. `make deploy` does not apply migrations. Migrations 0013 (`instances.device_renewal_at`) and 0014 (`revoked_instances`) follow the exact same apply-before-deploy order.

See [`../AGENTS.md`](../AGENTS.md) §3 for the full policy.
