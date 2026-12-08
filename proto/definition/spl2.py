"""Reference encoder for draft SPL/2. Only the signed public fixture is fixed.

Offline vectors supply the TLS exporter outputs. Live peers must obtain them
from fresh handshakes and use the computed exporter context, never these bytes.
"""

import hashlib
import hmac
import ipaddress
import json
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
        url = urlsplit(origin)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or url.path not in ("", "/")
            or "?" in origin
            or "#" in origin
            or any(ord(c) <= 32 for c in origin)
        ):
            raise ValueError("invalid origin")
        _ = url.port  # Reject malformed or out-of-range ports.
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
    bundle = (
        b"\x02"
        + field(origin, b"synthetic.dial.capability")
        + (2051222400).to_bytes(8, "big")
    )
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
    return {
        "status": "draft",
        "labels": LABEL,
        "frames": FRAME,
        "kinds": KIND,
        "statuses": STATUS,
        "fixture": hexmap(f),
        "vectors": sorted(cases, key=lambda entry: entry["id"]),
    }
