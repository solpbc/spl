"""Reference encoder for draft SPL/2. Only the signed public fixture is fixed.

Offline vectors supply the TLS exporter outputs. Live peers must obtain them
from fresh handshakes and use the computed exporter context, never these bytes.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import re
import uuid
from pathlib import Path
from urllib.parse import urlsplit

LABEL = {
    "cb": "EXPORTER-Channel-Binding",
    "pair_export": "EXPERIMENTAL-solstone-spl-kdf-v2",
    "migration_export": "EXPERIMENTAL-solstone-spl-migrate-v2",
    "pair_salt": "solstone/spl/pair/v2",
    "pair_device_key": "device",
    "pair_home_key": "home",
    "pair_device": "solstone/spl/pair/device/v2",
    "pair_home": "solstone/spl/pair/home/v2",
    "identity": "solstone/spl/pair/ident/v2",
    "move_ident": "solstone/spl/move/ident/v2",
    "commit": "solstone/spl/commit/v2",
    "kdev": "solstone/spl/kdev/v2",
    "kmig": "solstone/spl/kmig/v2",
    "d2h": "solstone/spl/d2h/v2",
    "h2d": "solstone/spl/h2d/v2",
    "md2h": "solstone/spl/move/d2h/v2",
    "mh2d": "solstone/spl/move/h2d/v2",
    "rt": "solstone/spl/revoked/traffic/v2",
    "rm": "solstone/spl/revoked/move/v2",
    "device": "solstone/spl/device/v2",
    "home": "solstone/spl/home/v2",
    "migrate": "solstone/spl/migrate/v2",
    "rekey": "solstone/spl/rekey/v2",
}
FRAME = {
    "auth": 1,
    "verdict": 2,
    "hello": 17,
    "home": 18,
    "commit": 19,
    "migrate": 33,
    "migrated": 34,
    "move_ident": 51,
    "move": 49,
    "moved": 50,
}
STATUS = {"ok": 0, "revoked": 1, "unknown": 2, "unavailable": 3}
KIND = {"traffic": 0, "move": 1}


def field(*values):
    return b"".join(len(x).to_bytes(2, "big") + x for x in values)


def label(name):
    return LABEL[name].encode("ascii")


def frame(name, *parts):
    return bytes([FRAME[name]]) + b"".join(parts)


def digest(data):
    return hashlib.sha256(data).digest()


def mac(key, data):
    return hmac.digest(key, data, "sha256")


def expand(prk, info, length=32):
    # Every SPL/2 output is at most one SHA-256 block.
    if not 0 < length <= 32:
        raise ValueError("unsupported HKDF length")
    return mac(prk, info + b"\x01")[:length]


def generation(prk, jid, handle, cid):
    keys = {k: expand(prk, field(label(k), jid, handle, cid)) for k in ("kdev", "kmig")}
    for k in ("d2h", "h2d", "md2h", "mh2d", "rt", "rm"):
        parent = "kdev" if k in ("d2h", "h2d", "rt") else "kmig"
        keys[k] = expand(keys[parent], field(label(k)))
    return keys


def canonical_origin(origin):
    parsed = urlsplit(origin)
    host = parsed.hostname
    if not host or not origin.isascii() or "%" in origin:
        return False
    if ":" in host:
        host = "[" + ipaddress.IPv6Address(host).compressed + "]"
    elif re.fullmatch(r"[0-9.]+", host):
        host = str(ipaddress.IPv4Address(host))
    elif len(host) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
        for part in host.split(".")
    ):
        return False
    port = parsed.port
    return port != 0 and origin == "https://" + host + (f":{port}" if port not in (None, 443) else "")


def synthetic_access(origin, jid, expires, **overrides):
    instance = str(uuid.UUID(bytes=jid))
    claims = dict(iss=urlsplit(origin.decode()).hostname, sub="instance:" + instance,
                  aud="spl-relay", scope="session.dial", ver=2, instance_id=instance,
                  iat=1700000000, exp=expires, jti="018bcfe5-6800-7000-8000-000000000001")
    claims.update(overrides)
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=")
    header = dict(typ="JWT", alg="EdDSA", kid="018bcfe5-6800-7000-8000-000000000002")
    # Only the relay authenticates this routing token. The bytes here are synthetic.
    token = b".".join([part(header), part(claims), base64.urlsafe_b64encode(bytes(64)).rstrip(b"=")])
    return b"\x02" + field(origin, token) + expires.to_bytes(8, "big")


def parse_link(blob):
    if blob[:1] == b"\x07" and len(blob) >= 5:
        count = blob[2]
        offset = 5 + count * 4
        if (
            blob[1] != 1
            or not 1 <= count <= 4
            or len(blob) != offset + 48
            or blob[3:5] == b"\0\0"
        ):
            raise ValueError("invalid direct link")
        candidates = [
            ipaddress.IPv4Address(blob[pos : pos + 4]) for pos in range(5, offset, 4)
        ]
        if any(ip.packed[0] == 0 or ip.packed[0] >= 224 for ip in candidates):
            raise ValueError("invalid address")
        return {
            "route": "direct",
            "port": int.from_bytes(blob[3:5], "big"),
            "candidates": [str(ip) for ip in candidates],
            "w": blob[offset : offset + 16].hex(),
            "psec": blob[offset + 16 :].hex(),
        }
    if blob[:1] == b"\x08" and len(blob) >= 50 and len(blob) == 50 + blob[49]:
        origin = blob[50:].decode() if blob[49] else "https://link.solstone.app"
        if not canonical_origin(origin):
            raise ValueError("noncanonical origin")
        return {
            "route": "relay",
            "origin": origin,
            "w": blob[1:17].hex(),
            "psec": blob[17:49].hex(),
        }
    raise ValueError("unknown version or invalid length")


def proof(keys, cb, handle, kind, status):
    mode = bytes([kind])
    code = bytes([status])
    td = mac(keys["md2h" if kind else "d2h"], field(label("device"), cb, handle, mode))
    purpose = (
        ("rm" if kind else "rt")
        if status == STATUS["revoked"]
        else ("mh2d" if kind else "h2d")
    )
    th = mac(keys[purpose], field(label("home"), cb, handle, mode, code, td))
    return frame("auth", b"\x02", mode, handle, td), frame("verdict", code, th)


def build(root: Path):
    fixed = json.loads((root / "proto/definition/spl2-fixture.json").read_text())
    f = {k: bytes.fromhex(v) for k, v in fixed.items()}
    for key, start, size in [
        ("psec", 32, 32),
        ("handle", 80, 16),
        ("new_handle", 96, 16),
        ("op", 112, 16),
        ("nd", 128, 32),
        ("nh", 160, 32),
        ("ekdf", 192, 32),
        ("ekdf_mig", 224, 32),
        ("auth_cb", 73, 32),
        ("move_cb", 93, 32),
    ]:
        f[key] = bytes(range(start, start + size))
    cb, w, psec, handle = (f[k] for k in ("cb", "w", "psec", "handle"))
    jid = bytearray(
        expand(mac(b"solstone/journal/v1", f["spki"]), b"solstone/jid/uuidv8/v1", 16)
    )
    jid[6] = (jid[6] & 15) | 128
    jid[8] = (jid[8] & 63) | 128
    jid = bytes(jid)
    cid, new_cid = digest(f["leaf"]), digest(f["new_leaf"])
    cases = []

    def case(name, operation, inputs, expected, negative=False):
        cases.append(
            {
                "id": name,
                "operation": operation,
                "inputs": inputs,
                "expected": expected,
                "class": "negative" if negative else "positive",
            }
        )

    def hexmap(values):
        return {k: v.hex() for k, v in values.items()}

    direct = bytes.fromhex("0701021b9ec000022ac633640a") + w + psec
    relay = b"\x08" + w + psec
    origin = b"https://relay.example"
    for name, wire in (
        ("direct", direct),
        ("relay-default", relay + b"\0"),
        ("relay-custom", relay + bytes([len(origin)]) + origin),
        ("old04", b"\x04" + bytes(39)),
        ("old05", b"\x05" + direct[1:]),
        ("old06", b"\x06" + bytes(26)),
        ("unknown", b"\x09" + direct[1:]),
        ("bad-count", direct[:2] + b"\xff" + direct[3:]),
        ("trailing", direct + b"\0"),
        ("truncated", direct[:-1]),
        ("bad-origin", relay + b"\x01\xff"),
        ("zero-port", direct[:3] + bytes(2) + direct[5:]),
        ("refused-address", direct[:9] + bytes([224]) + direct[10:]),
        *((name, relay + bytes([len(test)]) + test) for name, test in (
            ("upper-host", b"https://Relay.example"), ("trailing-slash", origin + b"/"),
            ("default-port", origin + b":443"), ("zero-padded-port", origin + b":0444"),
            ("dot-host", origin + b"."), ("unicode-host", "https://é.example".encode()),
            ("alabel", b"https://xn--9ca.example:8443"), ("ipv6", b"https://[2001:db8::1]"),
            ("scoped-ipv6", b"https://[fe80::1%25en0]"),
        )),
    ):
        try:
            result = parse_link(wire)
        except ValueError:
            result = {"route": "reject"}
        case(
            "link." + name,
            "parse_link",
            {"wire": wire.hex()},
            result,
            result["route"] == "reject",
        )

    # The body actually signed and the CSR actually hashed travel in the fixture.
    pair = mac(label("pair_salt"), psec)
    kc, kh = (expand(pair, field(label(k))) for k in ("pair_device_key", "pair_home_key"))
    expiry = 2051222400
    bundle = synthetic_access(origin, jid, expiry)
    for ver, name, access in ((7, "direct", b""), (8, "relay", bundle)):
        tagc = mac(kc, field(label("pair_device"), bytes([ver]), cb))
        body = handle + field(f["ca"], f["signature"], access)
        th = mac(kh, field(label("pair_home"), cb, tagc, digest(body)))
        ctx = digest(field(tagc, digest(body), f["csr"]))
        prk = mac(f["ekdf"], psec)
        keys = generation(prk, jid, handle, cid)
        commit = frame("commit", mac(keys["d2h"], field(label("commit"), cb)))
        outputs = dict(
            pair_prk=pair,
            kc=kc,
            kh=kh,
            tag_c=tagc,
            body=body,
            tag_h=th,
            ctx=ctx,
            prk=prk,
            jid=jid,
            cid=cid,
            hello=frame("hello", w, tagc),
            home=frame("home", field(body), th),
            commit=commit,
            **keys,
        )
        case(
            "pair." + name,
            "pair",
            {"version": ver, "relay_bundle": access.hex()},
            hexmap(outputs),
        )

    migctx = digest(field(jid, handle, cid, f["nh"], f["nd"]))
    migprk = mac(f["ekdf_mig"], f["nh"] + f["nd"])
    migbase = expand(migprk, field(label("migrate"), jid, handle, cid))
    migrated = generation(migbase, jid, handle, cid)
    case(
        "legacy.migrate",
        "migration",
        {},
        hexmap(
            dict(
                context=migctx,
                prk=migprk,
                base=migbase,
                request=frame("migrate", f["nd"]),
                response=frame("migrated", jid, handle, cid, f["nh"], f["nd"]),
                **migrated,
            )
        ),
    )
    moveprk = mac(f["nd"] + f["nh"], keys["kmig"])
    movebase = expand(moveprk, field(label("rekey"), f["op"], f["new_handle"]))
    moved = generation(movebase, jid, f["new_handle"], new_cid)
    case(
        "lineage.move",
        "move",
        {"parent_mig": keys["kmig"].hex()},
        hexmap(
            dict(
                prk=moveprk,
                base=movebase,
                new_cid=new_cid,
                request=frame("move", f["op"], f["nd"], field(f["new_csr"])),
                response=frame(
                    "moved", f["op"], f["new_handle"], f["nh"], field(f["new_leaf"])
                ),
                **moved,
            )
        ),
    )

    for kind_name, kind in KIND.items():
        channel = f["move_cb" if kind else "auth_cb"]
        for status in (0, 1):
            auth, verdict = proof(keys, channel, handle, kind, status)
            action = "discard" if status else ("move-only" if kind else "admit")
            case(
                "proof." + kind_name + "." + action,
                "proof",
                {
                    "kind": kind,
                    "status": status,
                    "cb": channel.hex(),
                    "auth": auth.hex(),
                    "verdict": verdict.hex(),
                },
                {"auth": auth.hex(), "verdict": verdict.hex(), "action": action},
            )
    auth, rev = proof(keys, f["auth_cb"], handle, 0, 1)
    _, ok = proof(keys, f["auth_cb"], handle, 0, 0)
    wrong = frame(
        "verdict",
        b"\x01",
        mac(
            keys["h2d"],
            field(label("home"), f["auth_cb"], handle, b"\0", b"\x01", auth[-32:]),
        ),
    )
    for name, a, v, decision in [
        ("bad-tag", auth[:-1] + bytes([auth[-1] ^ 1]), rev, "unknown"),
        ("wrong-key-id", auth[:3] + f["new_handle"] + auth[19:], rev, "unknown"),
        ("truncated", auth[:-1], rev, "close"),
        ("unknown-version", auth[:1] + b"\x03" + auth[2:], rev, "close"),
        ("wrong-revocation-key", auth, wrong, "retry"),
        (
            "move-key-on-traffic",
            auth,
            frame(
                "verdict",
                bytes([1]),
                mac(
                    keys["rm"],
                    field(
                        label("home"),
                        f["auth_cb"],
                        handle,
                        bytes([0]),
                        bytes([1]),
                        auth[-32:],
                    ),
                ),
            ),
            "retry",
        ),
        ("truncated-verdict", auth, ok[:-1], "retry"),
        ("unknown", auth, b"\x02\x02" + bytes(32), "retry"),
        ("unavailable", auth, b"\x02\x03" + bytes(32), "retry"),
    ]:
        case(
            "refuse." + name,
            "check_proof",
            {"auth": a.hex(), "verdict": v.hex(), "cb": f["auth_cb"].hex()},
            {"action": decision, "keep": True},
            True,
        )
    case(
        "mark.full",
        "mark",
        {"jid": jid.hex()},
        {
            "words": ["ancient", "viewpoint"],
            "colors": ["green", "indigo"],
            "glyphs": ["anchor", "ship"],
            "rotations": [0, 45],
        },
    )
    case(
        "identity.signed",
        "identity",
        {"spki": f["spki"].hex(), "cb": cb.hex()},
        {"result": "verified", "jid": jid.hex()},
    )
    case(
        "identity.trailing-spki",
        "identity",
        {"spki": (f["spki"] + b"\0").hex(), "cb": cb.hex()},
        {"result": "reject"},
        True,
    )
    case(
        "identity.wrong-session",
        "identity",
        {"spki": f["spki"].hex(), "cb": f["auth_cb"].hex()},
        {"result": "reject"},
        True,
    )
    case(
        "field.boundaries",
        "field",
        {"parts": ["", "00", "a5" * 256]},
        {"wire": field(b"", bytes([0]), bytes([165]) * 256).hex()},
    )
    for name, row, age, kind, valid, expected in (
        ("provisional-promotes", "provisional", 899, 0, True, "promote"),
        ("provisional-expired", "provisional", 900, 0, True, "unknown"),
        ("provisional-bad-tag", "provisional", 1, 0, False, "unknown"),
        ("provisional-refuses-move", "provisional", 1, 1, True, "unknown"),
        ("pending-move-before-expiry", "pending_move", 899, 0, True, "promote"),
        ("pending-move-expired", "pending_move", 900, 0, True, "unknown"),
        ("pending-move-no-move", "pending_move", 0, 1, True, "unknown"),
        ("pending-migration-no-move", "pending_migration", 0, 1, True, "unknown"),
        ("pending-migration-promote", "pending_migration", 1, 0, True, "promote"),
        ("active-after-lost-ok", "active", 901, 0, True, "admit"),
        ("restored-can-move", "active", 0, 1, True, "move-only"),
        ("predecessor-revoked", "revoked", 0, 0, True, "revoke"),
        ("predecessor-no-move", "revoked", 0, 1, True, "revoke"),
        ("tombstone-bad-tag", "revoked", 0, 1, False, "unknown"),
        ("tombstone-expired", "revoked", 90 * 86400, 0, True, "unknown"),
    ):
        binding = f["move_cb" if kind else "auth_cb"]
        a, v = proof(keys, binding, handle, kind, int(row == "revoked"))
        if not valid:
            a = a[:-1] + bytes([a[-1] ^ 1])
        state_keys = {
            k: keys[k]
            for k in (("d2h", "md2h", "rt", "rm") if row == "revoked" else keys)
        }
        want = {"action": expected}
        if expected != "unknown":
            want["verdict"] = v.hex()
        case(
            "state." + name,
            "home_state",
            {
                "row": row,
                "age": age,
                "cb": binding.hex(),
                "handle": handle.hex(),
                "keys": hexmap(state_keys),
                "auth": a.hex(),
            },
            want,
            expected in ("unknown", "revoke"),
        )
    # An identical retry returns exactly the original MOVED response. Its nonce
    # remains in protected pending storage until the new generation proves.
    original = frame("move", f["op"], f["nd"], field(f["new_csr"]))
    cached = frame("moved", f["op"], f["new_handle"], f["nh"], field(f["new_leaf"]))
    for name, nonce, csr in (
        ("identical", f["nd"], f["new_csr"]),
        ("changed", f["nh"], f["new_csr"]),
        ("changed-csr", f["nd"], f["csr"]),
    ):
        retry = frame("move", f["op"], nonce, field(csr))
        identical = retry == original
        case(
            "move.retry-" + name,
            "move_retry",
            {"original": original.hex(), "retry": retry.hex(), "cached": cached.hex()},
            {"result": "replay" if identical else "reject", "response": cached.hex() if identical else ""},
            not identical,
        )
    ident = frame("move_ident", field(f["move_signature"]))
    for name, wire, binding, key_id, spki, allow in (
        ("verified", ident, f["move_cb"], handle, f["spki"], True),
        ("absent", b"", f["move_cb"], handle, f["spki"], False),
        ("wrong-session", ident, cb, handle, f["spki"], False),
        ("wrong-handle", ident, f["move_cb"], f["new_handle"], f["spki"], False),
        ("wrong-key", ident, f["move_cb"], handle, f["other_spki"], False),
        ("bad-signature", ident[:-1] + bytes([ident[-1] ^ 1]), f["move_cb"], handle, f["spki"], False),
        ("truncated", ident[:-1], f["move_cb"], handle, f["spki"], False),
        ("trailing", ident + b"\0", f["move_cb"], handle, f["spki"], False),
    ):
        case("move-ident." + name, "move_identity",
             hexmap(dict(wire=wire, cb=binding, handle=key_id, spki=spki)), {"send_move": allow}, not allow)

    for state, available in (("present", True), ("error", True), ("absent", True), ("absent", False)):
        allow = state == "absent" and available
        case("device." + state + ("-with-move" if available else "-no-move"), "move_eligibility",
             dict(kdev=state, kmig=available), dict(open_move=allow), not allow)
    for name, peer, remote in (("match", True, jid), ("mismatch", True, bytes(16)), ("unverified", False, jid)):
        allow = peer and remote == jid
        case("ipc." + name, "approval", dict(verified_peer=peer, ipc_jid=remote.hex(), local_jid=jid.hex()),
             dict(approved=allow), not allow)

    def transition(name, start, events, pending, predecessor, cache, legacy, old_auth, lineage, negative):
        case("transition." + name, "lifecycle", dict(start=start, events=events.split()),
             dict(pending=pending, predecessor=predecessor, cache=cache, legacy=legacy,
                  old_auth=old_auth, lineage=lineage), negative)
    transition("move-supersede", "move", "issue-a issue-b", "b", True, True, False, "unknown", False, True)
    transition("move-expire", "move", "issue-a expire", "", True, False, False, "unknown", False, True)
    transition("move-promote", "move", "issue-a promote", "", False, False, False, "ok", True, False)
    transition("migration-retry", "migration", "issue-a issue-b", "b", False, False, True, "unknown", False, True)
    transition("migration-enforce", "migration", "issue-a promote", "", False, False, False, "ok", False, False)
    transition("pair-issued-floor", "pair", "issue-a", "a", False, False, False, "unknown", False, True)
    for source in ("pair", "migration", "move"):
        transition("revoke-unproven-" + source, source, "issue-a revoke", "", False, False, False, "revoked", True, True)
    transition("keyless", "move", "issue-a revoke age91", "", False, False, False, "unknown", True, True)
    for name, match, reason, legacy, floor, admit in (
        ("exact-after-ttl", "exact", "revoked", False, True, False),
        ("replaced-exact", "exact", "replaced", False, True, False),
        ("revoked-parent", "ancestor", "revoked", False, True, False),
        ("valid-successor", "ancestor", "replaced", False, True, True),
        ("cid-only", "cid", "revoked", True, True, False),
        ("cid-floor", "cid", "active", True, True, False),
        ("unrelated-cid", "none", "revoked", True, False, True),
    ):
        case("restore." + name, "restore_floor", dict(match=match, reason=reason, days=91,
             legacy_only=legacy, enforced=floor), dict(admit=admit), not admit)

    for name, candidate, now, usable in (
        ("valid", bundle, expiry-1, True),
        ("wrong-instance", synthetic_access(origin, bytes(16), expiry), expiry-1, False),
        ("bad-subject", synthetic_access(origin, jid, expiry, sub="instance:other"), expiry-1, False),
        ("expired", bundle, expiry, False),
        ("mismatched-exp", synthetic_access(origin, jid, expiry, exp=expiry+1), expiry-1, False),
        ("wrong-origin", synthetic_access(b"https://other.example", jid, expiry), expiry-1, False),
        ("wrong-scope", synthetic_access(origin, jid, expiry, scope="session.listen"), expiry-1, False),
    ):
        case("relay-access." + name, "relay_access", dict(bundle=candidate.hex(), origin=origin.decode(),
             jid=jid.hex(), now=now), dict(usable=usable), not usable)

    for name, inner, valid in (
        ("valid", body, True), ("trailing", body + b"\0", False),
        ("short-field", body[:-1], False), ("empty-cert", handle + field(b"", f["signature"], bundle), False),
        ("empty-signature", handle + field(f["ca"], b"", bundle), False),
    ):
        body_tag = mac(kh, field(label("pair_home"), cb, tagc, digest(inner)))
        case("pair-body." + name, "pair_body", hexmap(dict(body=inner, tag_h=body_tag, tag_c=tagc, kh=kh, cb=cb)),
             dict(valid=valid), not valid)
    for name, j, c, n, valid in (("valid", jid, cid, f["nd"], True),
                                  ("bad-jid", bytes(16), cid, f["nd"], False),
                                  ("bad-cid", jid, bytes(32), f["nd"], False),
                                  ("bad-nonce", jid, cid, f["nh"], False)):
        response = frame("migrated", j, handle, c, f["nh"], n)
        case("migrated." + name, "migration_echo", hexmap(dict(response=response, jid=jid, cid=cid, nd=f["nd"])),
             dict(valid=valid), not valid)
    for name, op, csr, ca, valid in (("valid", f["op"], f["new_csr"], f["ca"], True),
                                      ("wrong-op", handle, f["new_csr"], f["ca"], False),
                                      ("wrong-key", f["op"], f["csr"], f["ca"], False),
                                      ("wrong-issuer", f["op"], f["new_csr"], f["leaf"], False)):
        case("moved." + name, "moved_check", hexmap(dict(response=cached, operation_id=op, csr=csr, ca=ca)),
             dict(valid=valid), not valid)
    move_record = sorted(("mig", "handle", "jid", "ca", "dial", "dev", "op", "nd", "private_key", "csr", "moved"))
    for verified in (False, True):
        case("backup.verified" if verified else "backup.pending", "backup_projection",
             dict(stored=move_record, successor_verified=verified),
             dict(backup=[] if verified else sorted(("mig", "handle", "jid", "ca", "dial")),
                  local=[] if verified else move_record), True)

    for name, committed, closed, consumed, age, register, hello in (
        ("consumed-before-deadline", False, True, True, 299, True, True),
        ("direct-retry", False, True, False, 299, False, True),
        ("same-deadline", False, True, True, 300, False, False),
        ("claimed", False, False, True, 1, False, False),
        ("committed", True, True, True, 1, False, False),
    ):
        case("window." + name, "window_retry", dict(committed=committed, closed=closed, broker_consumed=consumed,
             age_seconds=age), dict(reregister=register, next_hello=hello), not hello)

    for source, event, keep in (("migration", "issue", True), ("migration", "promote", False),
                                ("pair", "issue", False), ("move", "issue", False)):
        before = ["other", "target"]
        rows = before if keep else ["other"]
        case("legacy-floor." + source + "-" + event, "legacy_enforce",
             dict(event=event, source=source, target="target", legacy_cids=before, carriers=before, issuances=before),
             dict(legacy_cids=rows, carriers=rows, issuances=rows), not keep)

    cert = f["transport_cert"]
    for name, chain, accept in (("expired", [cert], True), ("wrong-curve", [f["ca"]], False),
                                ("bad-signature", [cert[:-1] + bytes([cert[-1] ^ 1])], False),
                                ("extra-cert", [cert, f["ca"]], False)):
        case("transport." + name, "transport_leaf", dict(chain=[v.hex() for v in chain], now=1800000000),
             dict(accept=accept), not accept)
    # Exercise the authenticated response itself after each kind of staged issuance.
    for origin_state in ("provisional", "pending_migration", "pending_move"):
        for kind in (0, 1):
            channel = f["move_cb" if kind else "auth_cb"]
            request, response = proof(keys, channel, handle, kind, 1)
            case("staged-revoked." + origin_state + ("-move" if kind else "-traffic"), "home_state",
                 dict(row="revoked", source_row=origin_state, age=1, cb=channel.hex(), handle=handle.hex(),
                      keys=hexmap({k: keys[k] for k in ("d2h", "md2h", "rt", "rm")}), auth=request.hex()),
                 dict(action="revoke", verdict=response.hex()), True)
    return {
        "status": "draft",
        "labels": LABEL,
        "frames": FRAME,
        "kinds": KIND,
        "statuses": STATUS,
        "fixture": hexmap(f),
        "vectors": sorted(cases, key=lambda entry: entry["id"]),
    }
