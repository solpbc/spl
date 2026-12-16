# SPL/2

**Draft.** Test implementations use this document to agree on bytes before deployment. The [current pairing contract](pairing.md) defines versions 04–06. The [identity contract](identity.md) defines jid and cid. The [stream framing contract](framing.md) applies after admission.

## Transport

The home MUST select the complete TLS configuration from the ClientHello on the existing port. Select SPL/2 when the offered ALPN list includes the ASCII protocol name `solstone-spl/2`. Only an absent ALPN extension can select the legacy configuration, subject to the legacy rules below. Reject an unsupported list. Once the home has disabled legacy, it MUST also reject a ClientHello without ALPN before sending any legacy certificate. A keyed client or a client pairing with 07/08 MUST offer only SPL/2 and require TLS 1.3. Check the selected ALPN on every route. Clients SHOULD restrict key exchange to X25519MLKEM768 and SECP384R1 where their stack permits it and MAY verify the negotiated group. Apple’s Network.framework does not expose either control. An Apple client relies on the home’s group restriction and verifies TLS 1.3, ALPN and the P-384 transport certificate. The client MUST use a TLS configuration with no client credential, even if the peer requests a certificate. No legacy retry. Apply this on every carrier, including a one-request carrier.

For SPL/2 the home MUST enable only TLS 1.3 and exactly the groups X25519MLKEM768 and SECP384R1, in that order. The SPL/2 configuration uses a boot-scoped self-signed P-384 leaf with a generic subject, sends only that certificate, and never requests a client certificate. Disable resumption, ticket issuance and early data. Keep session state separate from legacy. The client requires exactly one DER X.509 certificate with a P-384 signing key, matching issuer and subject, and a valid self-signature. It verifies TLS CertificateVerify with that key. The transport leaf needs no DNS name, trust anchor or application-specific extension. Do not apply its validity dates or a Web PKI hostname or trust-chain check. The journal presents a generic subject and includes no journal identifiers in extensions. The client authenticates the home by the application exchange below. The leaf has no journal identity. SNI, the relay and a DNS name cannot authorize admission.

Take exporters from the connection that owns **inner TLS**. The channel binding is 32 bytes from `EXPORTER-Channel-Binding` with empty context. The pairing and migration exporters each take a 32-byte context. On Apple obtain the Security metadata of the ready TLS NWConnection, including the encrypted loopback connection on relay. Use the no-context exporter for the binding and the context-taking API for the KDF. Pass ASCII label lengths excluding NUL. On Android check bundled Conscrypt owns the actual SSLSocket or SSLEngine before opening it, then use its exporter after handshake. The Rust peer exports on the completed rustls connection. A missing, short or failed exporter closes the leg.

**Provider amendment, December 15, 2026.** iPhone, iPad, Mac and Android clients may use rustls with aws-lc-rs for inner TLS. When using rustls, take exporters from that connection. For MIGRATE, use the same admitted legacy connection. A missing, short or failed export closes the leg without fallback. Wire bytes, key exchange groups, exporter labels and contexts, and platform key storage requirements are unchanged.

## Conventions

Hex byte literals below are written without a prefix. Integers are unsigned, big endian. Concatenation is written `||`. `V(x)` is a u16 byte count followed by exactly x, including for empty x. `F(x,...)` concatenates V of every argument in order. Reject an argument longer than 65535. Labels are case-sensitive ASCII without a terminator. H is SHA-256. MAC is HMAC-SHA-256 with its full 32-byte output. Extract(salt, IKM) and Expand are HKDF-SHA-256. The first Extract argument is the salt and the second is the input keying material. Every Expand returns 32 bytes. Compare tags in constant time. `jid` is the 16 stamped UUID bytes. `cid` is SHA-256 of the complete issued leaf DER, 32 raw bytes. W, key_id and operation_id are 16 bytes. The device and home nonces, psec and cb are each 32 bytes. Generate random identifiers and secrets independently with a cryptographic RNG. Reject identifier collisions rather than reusing state.

## Pairing links and window

Keep the fragment envelope and Crockford decoding of the existing contract. Determine whether SPL/2 is required from the client’s trusted local pairing policy and its stored floor before interpreting the link. The link cannot lower that floor. Dispatch on the first decoded byte. A v2-required parser MUST reject 04, 05, 06 and all unknown versions. A rejected link causes no dial, credential change or legacy attempt.

| Version | Decoded octets in order |
|---|---|
| 07 | 07, 01 (IPv4), count (u8, 1–4), port (u16, 1–65535), count four-byte network addresses, W, psec |
| 08 | 08, W, psec, selector (u8), exactly selector bytes of origin |

Check the exact length before dialing. Apply the [direct-address allow list](pairing.md) to every candidate. Reject the whole link if any fails. Selector zero selects `https://link.solstone.app`. Other values count bytes of the custom relay origin. The origin on the wire is ASCII `https://` followed by a lowercase DNS hostname (internationalized names use DNS A-labels), canonical dotted-decimal IPv4, or a bracketed IPv6 address in RFC 5952 form. An optional port is a decimal integer from 1 to 65535 with no leading zeroes. Omit port 443. Use nonempty DNS labels of at most 63 characters, with letters or digits at either end and only letters, digits or hyphens inside. A numeric IPv4 address has four decimal octets without leading zeroes. Reject credentials, trailing dots, zone identifiers, any path (including a single slash), query, fragment and trailing bytes. Compare canonical origins byte for byte. Refuse a noncanonical encoding before dialing.

For 07, send HELLO to one candidate at a time. After an uncommitted leg closes, the client may try the next candidate with a fresh handshake and its new channel binding. Keep at most one HELLO outstanding across all candidates. Once COMMIT has been attempted, use the recovery procedure below. Send only W as the existing relay rendezvous key. Never derive W from psec. The journal holds psec only in volatile window state for five minutes. Never persist or log psec or the full link. One valid HELLO claims one connection. The home closes the leg silently if HELLO fails verification or cannot claim the window. A bad proof cannot consume the window. A disconnect before commit releases that connection’s claim. A relay bridge consumes its registration. If the window is still open, the home re-registers the same W for the time remaining before its original deadline. A committed, closed or expired window cannot re-register.

Apply global and per-source caps to unauthenticated handshakes and first frames across direct and relay, for pairing, traffic and move. Rate-limit failures and bound the handshake plus first frame to about five seconds. Failed proofs must never lock out a device. Perform no per-request certificate issuance, CSR parsing, identity signature, mark derivation or ledger mutation before verifying the relevant proof.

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

Status 00 is ok, 01 revoked, 02 unknown, 03 temporarily unavailable. For ok compute MAC(Hk or MH, input_h). For revoked compute MAC(RT or RM according to the verified connection kind, input_h). The home MUST verify tag_d for the requested kind first. Unknown key or invalid proof, including against a tombstone, returns 02 plus 32 random bytes. Return the same unknown for an expired provisional handle, an expired or superseded pending handle, and a move-mode AUTH on an unproven generation. A fresh valid traffic AUTH can promote an eligible pending generation as specified below. Unavailable storage returns 03 plus 32 random bytes. Neither status authenticates the peer. An unknown version, kind or frame type ends the leg. An unexpected, truncated, malformed or unverifiable response ends the leg. In every such case retain the pairing, then try another permitted route; when exhausted, report the failure. Close the connection after this SPL session. Never restart the authentication mechanism on the same TLS connection. Never negotiate legacy, clear a stickiness flag or unpair because of a TLS alert, relay refusal, unknown or timeout.

Only a verified revoked verdict for the pending AUTH on this same connection removes the corresponding local generation. Never apply a late result to a replacement generation. On verified traffic ok the device may open the mux. On verified move ok it waits for the journal identity frame below. Home must not accept early application bytes in place of a proof or expose a stream handler before admission. Preserve read-ahead for the next permitted frame. Only inside a length-framed mux may the receiver bound and discard a forbidden stream frame without invoking its handler. Before the mux, including during move, an unexpected type or invalid length closes the leg. Never scan ahead for another frame type.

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

Validate the outer length, read exactly the bytes and verify the MAC before decoding any body field. Require a nonempty CA certificate and signature, exact field lengths and no trailing body bytes. ident_sig is strict DER ECDSA-Sig-Value over SHA-256(signed), using the journal P-256 CA key. Hash once. Read exactly one CA certificate in DER. Extract its original subjectPublicKeyInfo bytes before a platform key API can normalize them. Require matching issuer and subject, verify its self-signature, and validate and canonically re-encode its P-256 SPKI as defined in [identity.md](identity.md). The journal identity check uses that key and its proof of possession. It requires no public trust chain, hostname, certificate date check or Web PKI usage profile. The sole alternative point encoding accepted there is compressed P-256. Reject explicit parameters, off-curve points, unused bits and trailing DER. Verify ident_sig against local cb and W. Compute jid and the full journal mark locally with the existing mark algorithm and assets. Reject a signature failure before display or persistence. Never use a peer's jid, words, picture or transport leaf to select the mark.

An empty relay_bundle carries no relay access. Otherwise its octets are 02 || V(origin) || V(device_token) || expires_at (u64 Unix seconds). Parse the entire bundle, consuming all bytes. Require the canonical origin defined above. For 08 it MUST equal the origin selected by the link, including when the selector was zero. Decode the ASCII compact JWT according to the [v2 instance capability contract](tokens.md). Require its JOSE header and exact v2 claim set, the origin’s issuer hostname, audience `spl-relay`, scope `session.dial`, integer version 2, and `instance_id` equal to the locally derived jid in UUID text. The subject MUST be `instance:` followed by that same UUID. Require integer epoch times, exp greater than iat and the current time, and exp equal to expires_at. These checks determine whether the capability can be used for routing. The relay verifies its signature for admission. Only the journal identity exchange authenticates the journal. Reject an invalid supplied bundle. A relay pairing requires a usable matching bundle before COMMIT. A direct pairing can complete with no bundle.

Following PAIR_HOME the home permits only the pairing HTTP exchange over the existing mux. Accept one POST to /app/network/pair on that bound connection without a token query. The JSON request carries the PEM CSR in `csr` and accepts the existing `device_label`, `platform` and `client_label` fields under the naming and hint rules in [pairing.md](pairing.md). The success response carries the PEM issued leaf in `client_cert` and its lowercase `sha256:`-prefixed fingerprint in `cid`. Decode the exact CSR DER from the PEM once. Require an ECDSA-P256 client key and verify the CSR signature. Issue the client certificate with the existing [client certificate profile](pairing.md). Its cid is permanently ineligible for legacy admission from issuance. The device verifies the leaf’s signature with its paired CA, checks the issuer against that CA and the leaf’s public key against its requested key, and compares the returned cid with the fingerprint computed over the exact leaf DER. Reject other endpoints and ordinary streams. Symmetric transcript and generation derivation:

~~~
ctx = H(F(tag_c, H(body), csr_der))
Ekdf = TLS-Exporter("EXPERIMENTAL-solstone-spl-kdf-v2", ctx, 32)
prk = Extract(Ekdf, psec)
K_dev = Expand(prk, F("solstone/spl/kdev/v2", jid, key_id, cid))
K_mig = Expand(prk, F("solstone/spl/kmig/v2", jid, key_id, cid))
COMMIT = 13 || MAC(D, F("solstone/spl/commit/v2", cb))
~~~

The device durably stores both secrets as unconfirmed before sending COMMIT as the entire binary request body of POST /app/network/pair/commit on the same restricted mux. Before commit, a pending row cannot authenticate. Only a verified commit consumes the window and persists one provisional row, atomically. After persistence succeeds the home sends and flushes HTTP 204 No Content, then closes the carrier. EOF after the device has attempted COMMIT leaves the outcome uncertain. Keep staged keys, obtain local mark approval and try fresh traffic AUTH. Do not repeat the issuance POST. Local mark mismatch erases the unconfirmed choice and prevents promotion. Until local confirmation, the client sends no AUTH or ingest. On a graphical device, confirm the full local mark against the journal's display. On the same computer, verify the journal peer on an OS-authenticated same-account IPC channel and obtain its jid over that channel. Approve only if that jid equals the jid derived locally from this pairing. A mismatch leaves this generation unapproved. A port file, loopback address or two answers from the same unauthenticated endpoint cannot establish that identity. On a words-only headless client, the owner may instead confirm the words and explicitly accept reliance on where the link came from. An owner who receives a forwarded link relies on the sender for its provenance. The mark identifies the journal's P-256 signing key.

After local confirmation the first valid traffic AUTH atomically promotes and enforces the provisional row before returning ok. Promotion expires 15 minutes after commit. Already-active rows can answer a retry after a lost ok. Persist the owner's local approval for this jid and key_id only. Retrying the same generation retains approval. A new generation cannot inherit it. Keep the device record unconfirmed until the client verifies its first traffic ok. Unknown never erases staged keys. Try the next leg, then tell the owner; only the owner can abandon and start over. A verified revoked verdict still discards. Expiry is enforced by the home on promotion, never a client-side signal to discard.

## Legacy migration

Accept migration only on an admitted TLS 1.3 legacy mTLS carrier bound to the device cid. The home MUST check the actual negotiated group is X25519MLKEM768 or SECP384R1. In an ordinary mux stream POST /app/network/spl-migrate with a binary body; a successful response has exactly the response bytes below. Failures never issue keys or change a floor. The device uses the journal identity from the admitted channel and its own leaf fingerprint. Verify echoed identities and request nonce.

~~~
MIGRATE = 21 || n_dev
MIGRATED = 22 || jid || key_id || cid || n_home || n_dev
mig_ctx = H(F(jid, key_id, cid, n_home, n_dev))
Ekdf_mig = TLS-Exporter("EXPERIMENTAL-solstone-spl-migrate-v2", mig_ctx, 32)
mig_prk = Extract(Ekdf_mig, n_home || n_dev)
base = Expand(mig_prk, F("solstone/spl/migrate/v2", jid, key_id, cid))
~~~

For migration and move, derive K_dev and K_mig from base exactly as from prk in pairing, with the resulting generation's jid, key_id and cid. Both migration exporters run on the original admitted TLS connection. The home durably persists the pending generation before returning MIGRATED. Migration reuses the existing legacy cid. It remains eligible on legacy until enforcement, so a device that lost MIGRATED can retry on a fresh admitted legacy mTLS connection. Each new admitted MIGRATE replaces the previous unproven migration for that cid. Retire the previous handle as unknown and discard its pending keys. Never replace an enforced generation this way.

The device durably stages the response before its first fresh traffic proof and then offers only SPL/2. On a valid fresh traffic proof, atomically activate and enforce that generation. Before returning ok, make its cid permanently legacy-ineligible and close any existing legacy carriers and in-flight legacy issuance for that cid. Other eligible devices retain their legacy access. Serialize migration, enforcement and revocation. A device that has staged a superseded generation retains its keys on unknown and follows the normal route and owner-recovery rules. A failed proof on one route followed by an authenticated success on another warrants a security notice and an offer to re-pair. Never automatically re-migrate an established device.

## Phone move and revocation

Store K_dev device-bound whenever available. Store K_mig in a separate migratable, nonsynchronizable protected item on iOS (AfterFirstUnlock, synchronizable false). The backup carries K_mig with the predecessor key_id, jid, paired journal CA public key or certificate, and the dial information needed to find that journal. Only a device that positively determines K_dev is absent and has K_mig may open a move connection. A device holding K_dev never opens kind 01. An error reading K_dev ends the attempt with an error.

After a verified move ok, the home sends MOVE_IDENT. The device verifies the strict DER ECDSA-P256 signature with the journal CA public key retained at pairing, over SHA-256 of the indicated fields, hashed once. Use this inner connection’s cb and the predecessor key_id used in AUTH. Only then may the device send MOVE. A missing, malformed or invalid frame ends the leg before the device sends MOVE or any further application bytes. No mux opens.

For a new operation, generate a fresh ECDSA-P256 client key, operation_id and n_dev. Persist the operation_id, n_dev, fresh private key, exact signed CSR DER and any received MOVED in device-bound storage (ThisDeviceOnly or platform equivalent), outside backup-migratable storage. A retry reuses those exact CSR bytes. CSR and issued leaf are DER. The newly issued cid is permanently legacy-ineligible.

~~~
move_signed = F("solstone/spl/move/ident/v2", cb, predecessor_key_id)
MOVE_IDENT = 33 || V(ident_sig)
MOVE = 31 || operation_id || n_dev || V(csr_der)
MOVED = 32 || operation_id || new_key_id || n_home || V(new_leaf_der)
move_prk = Extract(n_dev || n_home, old_K_mig)
base = Expand(move_prk, F("solstone/spl/rekey/v2", operation_id, new_key_id))
~~~

Look up retries by predecessor and operation_id. Refuse changed nonce or CSR for the same operation. Identical retries return the original response while pending. The pending move expires 15 minutes after the first MOVED. A retry cannot extend its deadline. A new operation_id under the same predecessor supersedes any unproven move. Remove the superseded or expired generation and its cached move material. Late AUTH on its handle returns unknown. The device keeps its predecessor until the successor is verified and can begin a fresh operation under that predecessor. The home verifies the ECDSA-P256 CSR signature and key, allocates a new random handle and nonce, and persists the pending generation and replay metadata atomically. The client checks operation_id, the leaf issuer and signature against the paired CA, and the leaf’s public key against the exact staged CSR, then computes the new cid before storing the new generation alongside its predecessor. The home MUST store both move nonces and any cached response containing n_home only in the protected key store. Replay metadata outside that store may refer to its record. Never log raw secrets. An interrupted session can resume with the same inputs. On a fresh traffic proof of the new generation, atomically activate and enforce it, tombstone the predecessor, close the predecessor's carriers and record one owner-visible lineage event. Keep a durable parent relation independent of the tombstone TTL. Purge both cached nonces and the cached MOVED on promotion, expiry, supersession and revocation. On the first verified successor traffic ok, the device deletes local predecessor credentials and clears the device-bound pending operation. The successor keeps its own device-bound traffic key, signing key and migratable move credential. A duplicate proof of the active generation cannot repeat retirement or notification. Replacement retirement applies to the predecessor; an explicit revocation of a lineage also revokes all its descendants, including pending operations. A concurrent owner revocation takes precedence over pending promotion.

A revoked row retains only key_id, D, MD, RT, RM, a local reason and revocation/expiry times in an owner-only redacted key store. Delete both parent secrets and both home-ok keys. A tombstone verifies either kind of AUTH then can MAC only revoked. It cannot issue ok, move or admit. At 90 days delete all four tombstone keys and answer unknown. Keep the permanent keyless lineage record described below. On explicit revocation, close live carriers and tombstone every affected issued generation, including provisional pairing, pending migration and pending move, in the same protected store. A device with staged credentials receives an authenticated revoked verdict for its valid proof until the tombstone keys expire. Serialize revocation with admission and promotion. Never persist raw secrets in the authorization ledger, debug representation, operation replay log or relay. On Linux store both credentials in a file readable and writable only by the owner.

### Restoring a journal

A tombstone MUST distinguish an owner or lineage revocation (`revoked`) from retirement after a successful move (`replaced`). Both produce the same authenticated revoked verdict on the wire. Keep a permanent keyless lineage record outside the state a backup restore replaces. Record each generation’s key_id, cid, parent, enforced floor and any retirement reason. During an in-place restore, reconcile the backup against the surviving records before allowing admission. Keep current lineage records even for rows the backup omits. A restored row whose own key_id was revoked or replaced stays retired. An ancestor with reason `revoked` blocks its descendants. A `replaced` ancestor alone permits a valid successor. Match a legacy-only backup row by cid. A known retirement or enforced legacy floor prevents legacy admission at any age. Do not restore live secrets or ok keys for blocked rows. Preserve surviving tombstones for the remainder of their original lifetime. Restoring a backup cannot restart that lifetime or revive a deleted key. If no current state survives, the home cannot recover revocations made after the backup. The restore screen MUST list returning devices for the owner to confirm.

## Switching legacy off

New homes start SPL/2-only. For existing homes irreversibly disable legacy when all surviving admitted rows are enforced. Pending/provisional alone does not satisfy this predicate. Independently disable by the release's cutoff date, an owner's explicit disable, or a disable-only emergency switch. Refuse new legacy admissions and close existing legacy carriers on disable. Keep the per-row enforced floor even while another row needs legacy. Restore or missing state must never act as an implicit instruction to relax an already-known floor. A client retains its own floor independently of the home. An old client still needs to update or pair again.
