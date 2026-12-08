# SPL/2

**Draft.** Test implementations use this document to agree on bytes before deployment. The [current pairing contract](pairing.md) defines versions 04–06. The [identity contract](identity.md) defines jid and cid. The [stream framing contract](framing.md) applies after admission.

## Transport

The home MUST select the complete TLS configuration from the ClientHello on the existing port. Select SPL/2 when the offered ALPN list includes the ASCII protocol name `solstone-spl/2`. Only an absent ALPN extension can select the legacy configuration, subject to the legacy rules below. Reject an unsupported list. A keyed client or a client pairing with 07/08 MUST offer only SPL/2, check the selected name, and require TLS 1.3. No legacy retry. Apply this on every carrier, including a one-request carrier.

For SPL/2 the home MUST enable only TLS 1.3 and exactly the groups X25519MLKEM768 and SECP384R1, in that order. The SPL/2 configuration uses a boot-scoped self-signed P-384 leaf with a generic subject, sends only that certificate, and never requests a client certificate. Disable resumption, ticket issuance and early data. Keep session state separate from legacy. The client verifies that the handshake presents exactly one valid self-signed P-384 signing leaf and verifies TLS CertificateVerify. It authenticates the home by the application exchange below. The leaf has no journal identity. SNI, the relay and a DNS name cannot authorize admission.

Take exporters from the connection that owns **inner TLS**. The channel binding is 32 bytes from `EXPORTER-Channel-Binding` with empty context. The pairing and migration exporters each take a 32-byte context. On Apple obtain the Security metadata of the ready TLS NWConnection, including the encrypted loopback connection on relay. Use the no-context exporter for the binding and the context-taking API for the KDF. Pass ASCII label lengths excluding NUL. On Android check bundled Conscrypt owns the actual SSLSocket or SSLEngine before opening it, then use its exporter after handshake. The Rust peer exports on the completed rustls connection. A missing, short or failed exporter closes the leg.

## Conventions

Hex byte literals below are written without a prefix. Integers are unsigned, big endian. Concatenation is written `||`. `V(x)` is a u16 byte count followed by exactly x, including for empty x. `F(x,...)` concatenates V of every argument in order. Reject an argument longer than 65535. Labels are case-sensitive ASCII without a terminator. H is SHA-256. MAC is HMAC-SHA-256 with its full 32-byte output. Extract and Expand are HKDF-SHA-256. Every Expand returns 32 bytes. Compare tags in constant time. `jid` is the 16 stamped UUID bytes. `cid` is SHA-256 of the complete issued leaf DER, 32 raw bytes. W, key_id and operation_id are 16 bytes. The device and home nonces, psec and cb are each 32 bytes. Generate random identifiers and secrets independently with a cryptographic RNG. Reject identifier collisions rather than reusing state.

## Pairing links and window

Keep the fragment envelope and Crockford decoding of the existing contract. Dispatch on the first decoded byte. A v2-required parser MUST reject 04, 05, 06 and all unknown versions. A rejected link causes no dial, credential change or legacy attempt.

| Version | Decoded octets in order |
|---|---|
| 07 | 07, 01 (IPv4), count (u8, 1–4), port (u16, 1–65535), count four-byte network addresses, W, psec |
| 08 | 08, W, psec, selector (u8), exactly selector bytes of origin |

Check the exact length before dialing. Apply the [direct-address allow list](pairing.md) to every candidate. Reject the whole link if any fails. Selector zero means the default relay. Other values count UTF-8 bytes of a custom HTTPS origin. Reject invalid UTF-8, credentials, path other than root, query, fragment, invalid authority and trailing bytes. Send only W as the existing relay rendezvous key. Never derive W from psec. The journal holds psec only in volatile window state for five minutes. Never persist or log psec or the full link. One valid HELLO claims one connection. A bad proof cannot consume the window. A disconnect before commit releases the claim within its original lifetime. Limit concurrent attempts across direct and relay, rate-limit failures, and bound handshake plus first frame to about five seconds. Failed proofs must never lock out a device. Perform no CSR parsing, identity signature, mark derivation or ledger mutation for an unauthenticated request.

## Device and home proof

Read exactly the following dedicated pre-mux frames, independent of TLS record boundaries. A traffic connection uses kind 00. A move connection uses kind 01. Each generation holds K_dev for traffic and K_mig for movement. Expand each parent with F of the indicated single ASCII label.

| Key | Parent | Label |
|---|---|---|
| D | K_dev | solstone/spl/d2h/v2 |
| Hk | K_dev | solstone/spl/h2d/v2 |
| MD | K_mig | solstone/spl/move/d2h/v2 |
| MH | K_mig | solstone/spl/move/h2d/v2 |
| RT | K_dev | solstone/spl/revoked/traffic/v2 |
| RM | K_mig | solstone/spl/revoked/move/v2 |

~~~
AUTH    = 01 || 02 || kind || key_id || tag_d
tag_d   = MAC(D or MD, F("solstone/spl/device/v2", cb, key_id, kind))
VERDICT = 02 || status || tag_h
input_h = F("solstone/spl/home/v2", cb, key_id, kind, status, tag_d)
~~~

Status 00 is ok, 01 revoked, 02 unknown, 03 temporarily unavailable. For ok compute MAC(Hk or MH, input_h). For revoked compute MAC(RT or RM according to the verified connection kind, input_h). The home MUST verify tag_d for the requested kind first. Unknown key or invalid proof, including against a tombstone, returns 02 plus 32 random bytes. Unavailable storage returns 03 plus 32 random bytes. Neither status authenticates the peer. An unknown version, kind or frame type ends the leg. An unexpected, truncated, malformed or unverifiable response ends the leg. In every such case retain the pairing, then try another permitted route; when exhausted, report the failure. Close the connection after this SPL session. Never restart the authentication mechanism on the same TLS connection. Never negotiate legacy, clear a stickiness flag or unpair because of a TLS alert, relay refusal, unknown or timeout.

Only a verified revoked verdict for the pending AUTH on this same connection removes the corresponding local generation. Never apply a late result to a replacement generation. On verified traffic ok the device may open the mux. On verified move ok it may only run the move messages below. Home must not accept early application bytes in place of a proof or expose a stream handler before admission. Preserve read-ahead for the next permitted frame. Bound and discard forbidden frames without invoking their application handlers.

## Pairing transcript

The window fixes link_ver as one octet (07 or 08). HELLO is the first application frame on a new connection. All parties use this connection's cb.

~~~
pair_prk = Extract("solstone/spl/pair/v2", psec)
kc = Expand(pair_prk, F("device"))
kh = Expand(pair_prk, F("home"))
tag_c = MAC(kc, F("solstone/spl/pair/device/v2", link_ver, cb))
PAIR_HELLO = 11 || W || tag_c
signed = F("solstone/spl/pair/ident/v2", cb, W)
body = key_id || V(ca_cert_der) || V(ident_sig) || V(relay_bundle)
tag_h = MAC(kh, F("solstone/spl/pair/home/v2", cb, tag_c, H(body)))
PAIR_HOME = 12 || V(body) || tag_h
~~~

Validate the outer length, read exactly the bytes and verify the MAC before decoding any body field. Require a nonempty CA certificate and signature, exact field lengths and no trailing body bytes. ident_sig is strict DER ECDSA-Sig-Value over SHA-256(signed), using the journal P-256 CA key. Hash once. Verify the CA's self-signature and its P-256 identity as defined in [identity.md](identity.md), including validation and canonical re-encoding of its SPKI. The sole alternative point encoding accepted there is compressed P-256. Reject explicit parameters, off-curve points, unused bits and trailing DER. Verify ident_sig against local cb and W. Compute jid and the full journal mark locally with the existing mark algorithm and assets. Reject a signature failure before display or persistence. Never use a peer's jid, words, picture or transport leaf to select the mark.

An empty relay_bundle carries no relay access. Otherwise its octets are 02 || V(origin) || V(device_token) || expires_at (u64 Unix seconds). Require origin as for the link, and a nonempty ASCII instance dial capability. The [instance capability](tokens.md) remains opaque for authentication of the journal. Store or use it only for the locally derived journal. A relay form needs a usable matching origin and access for future dials. A direct form can complete with no bundle.

Following PAIR_HOME the home permits only the pairing HTTP exchange over the existing mux. Accept one POST to /app/network/pair on that bound connection without a token query. The JSON request carries the PEM CSR in `csr`. The success response carries the PEM issued leaf in `client_cert` and its lowercase `sha256:`-prefixed fingerprint in `cid`. Decode the exact CSR DER from the PEM once. Validate the CSR signature and client key. The device verifies the issuer, the issued leaf's public key against its requested key, and the returned cid against its locally computed cid. Reject other endpoints and ordinary streams. Symmetric transcript and generation derivation:

~~~
ctx = H(F(tag_c, H(body), csr_der))
Ekdf = TLS-Exporter("EXPERIMENTAL-solstone-spl-kdf-v2", ctx, 32)
prk = Extract(Ekdf, psec)
K_dev = Expand(prk, F("solstone/spl/kdev/v2", jid, key_id, cid))
K_mig = Expand(prk, F("solstone/spl/kmig/v2", jid, key_id, cid))
COMMIT = 13 || MAC(D, F("solstone/spl/commit/v2", cb))
~~~

The device durably stores both secrets as unconfirmed before sending COMMIT as the entire binary request body of POST /app/network/pair/commit on the same restricted mux. Before commit, a pending row cannot authenticate. Only a verified commit consumes the window and persists one provisional row, atomically. The home closes the carrier after commit. Local mark mismatch erases the unconfirmed choice and prevents promotion. Until local confirmation, the client sends no AUTH or ingest. On a graphical device, confirm the full local mark against the journal's display. On the same computer, an OS-authenticated same-account channel with verified journal peer identity also permits confirmation. A port file, loopback address or two answers from the same unauthenticated endpoint cannot establish that identity. On a words-only headless client, the owner may instead confirm the words and explicitly accept reliance on where the link came from. An owner who receives a forwarded link relies on the sender for its provenance. The mark identifies the journal's P-256 signing key.

After local confirmation the first valid traffic AUTH promotes the provisional row atomically and returns ok. Promotion expires 15 minutes after commit. Already-active rows can answer a retry after a lost ok. Persist the owner's local approval across retries. Keep the device record unconfirmed until the client verifies its first traffic ok. Unknown never erases staged keys. Try the next leg, then tell the owner; only the owner can abandon and start over. A verified revoked verdict still discards. Expiry is enforced by the home on promotion, never a client-side signal to discard.

## Legacy migration

Accept migration only on an existing admitted legacy mTLS carrier bound to the device cid. The home MUST check the actual negotiated group is X25519MLKEM768 or SECP384R1. In an ordinary mux stream POST /app/network/spl-migrate with a binary body; a successful response has exactly the response bytes below. Failures never issue keys or change a floor. The device uses the journal identity from the admitted channel and its own leaf fingerprint. Verify echoed identities and request nonce.

~~~
MIGRATE = 21 || n_dev
MIGRATED = 22 || jid || key_id || cid || n_home || n_dev
mig_ctx = H(F(jid, key_id, cid, n_home, n_dev))
Ekdf_mig = TLS-Exporter("EXPERIMENTAL-solstone-spl-migrate-v2", mig_ctx, 32)
mig_prk = Extract(Ekdf_mig, n_home || n_dev)
base = Expand(mig_prk, F("solstone/spl/migrate/v2", jid, key_id, cid))
~~~

For migration and move, derive K_dev and K_mig from base exactly as from prk in pairing, with the resulting generation's jid, key_id and cid. Both migration exporters run on the original admitted TLS connection. The home holds the new row pending; it admits only a fresh traffic proof for promotion. Device writes the generation durably before that proof and then offers only SPL/2. The home promotes and enforces the row before sending ok. Serialize promotions and reject conflicting migrations of an enforced row. Before either side stages keys, an interrupted migration may start afresh on admitted legacy mTLS. A rerun on a new TLS connection creates a different exporter and must never overwrite an outstanding staged generation silently. Where the pending key is lost or cannot be proven, require owner recovery. A failed proof on one route followed by an authenticated success on another warrants a security notice and an offer to re-pair. Never automatically re-migrate an established device.

## Phone move and revocation

Store K_dev device-bound whenever available. Store K_mig in a separate migratable, nonsynchronizable protected item on iOS (AfterFirstUnlock, synchronizable false). A restored device with only K_mig authenticates in move mode. It generates a new local signing key and fresh operation_id and n_dev. Keep those operation inputs durable across retries. Only the following binary exchange is permitted after move ok. No mux opens. CSR and issued leaf are DER. The new certificate binds the fresh key and establishes its new cid.

~~~
MOVE = 31 || operation_id || n_dev || V(csr_der)
MOVED = 32 || operation_id || new_key_id || n_home || V(new_leaf_der)
move_prk = Extract(n_dev || n_home, old_K_mig)
base = Expand(move_prk, F("solstone/spl/rekey/v2", operation_id, new_key_id))
~~~

Look up retries by predecessor and operation_id. Refuse changed nonce or CSR for the same operation. Identical retries return the original response while pending; reserve at most one replacement per predecessor. The home verifies the CSR, allocates a new random handle and nonce, and persists the pending generation and replay metadata atomically. The client checks operation_id, issuer and leaf public key and computes the new cid before storing the new generation alongside its predecessor. The home MUST store both move nonces and any cached response containing n_home only in the protected key store. Replay metadata outside that store may refer to its record. Never log raw secrets. An interrupted session can resume with the same inputs. On a fresh traffic proof of the new generation, atomically activate it, tombstone the predecessor, close the predecessor's carriers and record one owner-visible lineage event. Keep a durable parent relation independent of the tombstone TTL. A duplicate proof of the new active generation cannot repeat retirement or notification. Replacement retirement applies to the predecessor; an explicit revocation of a lineage also revokes all its descendants, including pending operations. A concurrent owner revocation takes precedence over pending promotion.

A revoked row retains only key_id, D, MD, RT, RM, a local reason and revocation/expiry times in an owner-only redacted key store. Delete both parent secrets and both home-ok keys. A tombstone verifies either kind of AUTH then can MAC only revoked. It cannot issue ok, move or admit. Expire it after 90 days; afterward answer unknown. Live sessions and pending migrations are invalidated at revocation. Serialize revocation with admission and promotion. Never persist raw secrets in the authorization ledger, debug representation, operation replay log or relay. On Linux store both credentials in a file readable and writable only by the owner.

### Restoring a journal

A tombstone MUST distinguish an owner or lineage revocation (`revoked`) from retirement after a successful move (`replaced`). Both produce the same authenticated revoked verdict on the wire. During an in-place restore, compare restored rows with the surviving current key store before admitting a connection. An exact key_id match against either current tombstone stays revoked. An ancestor with reason `revoked` also blocks the descendant. A `replaced` ancestor alone permits its valid successor to remain active. Preserve later revocations during the restore transaction. If no current key store survives, the home cannot recover revocations made after the backup. The restore screen MUST list returning devices for the owner to confirm.

## Switching legacy off

New homes start SPL/2-only. For existing homes irreversibly disable legacy when all surviving admitted rows are enforced. Pending/provisional alone does not satisfy this predicate. Independently disable by the release's cutoff date, an owner's explicit disable, or a disable-only emergency switch. Refuse new legacy admissions and close existing legacy carriers on disable. Keep the per-row enforced floor even while another row needs legacy. Restore or missing state must never act as an implicit instruction to relax an already-known floor. A client retains its own floor independently of the home. An old client still needs to update or pair again.
