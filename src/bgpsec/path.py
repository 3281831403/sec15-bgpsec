"""BGPsec update validation: segments, prefix origin and per hop signatures."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json

ERROR = "invalid bgpsec update"
STAGES = ("update", "segment", "origin", "signature", "verdict")
AFI = ("ipv4", "ipv6")
MAX_ASN = 4294967295
MIN_ASN = 1
MAX_PATH = 9
MAX_PCOUNT = 8
AS_TRANS = 23456
HEX = "0123456789abcdef"
REQUIRED_KEYS = frozenset(
    {"afi", "local_as", "prefix", "as_path", "pcount", "flags", "keys", "signatures"}
)
HOP_TAG = b"bgpsec-hop"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _hex(value, size):
    text = _text(value, 64)
    if len(text) != size:
        raise ValueError(ERROR)
    if any(char not in HEX for char in text):
        raise ValueError(ERROR)
    return text


def _asn(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(ERROR)
    if not MIN_ASN <= value <= MAX_ASN:
        raise ValueError(ERROR)
    return value


def _flag(value):
    # Booleans and floats are not the integer flag values 0 and 1.
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(ERROR)
    if value not in (0, 1):
        raise ValueError(ERROR)
    return value


def canonical_update(raw):
    """Serialize an update into compact, key-sorted canonical bytes."""
    return json.dumps(
        raw, sort_keys=True, ensure_ascii=True, separators=(",", ":")
    ).encode("ascii")


def update_digest(raw):
    """Return the lowercase digest of the canonical update."""
    return hashlib.sha256(canonical_update(raw)).hexdigest()


def bgpsec_profile():
    """Report the vocabulary, the limits and the stage list."""
    return {
        "afi": list(AFI),
        "stages": list(STAGES),
        "max_path": MAX_PATH,
        "max_pcount": MAX_PCOUNT,
        "max_asn": MAX_ASN,
        "as_trans": AS_TRANS,
    }


def parse_update(raw):
    """Check the envelope and the local autonomous system number."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if frozenset(raw) != REQUIRED_KEYS:
        raise ValueError(ERROR)
    afi = _text(raw["afi"], 8)
    if afi not in AFI:
        raise ValueError(ERROR)
    local_as = _asn(raw["local_as"])
    if not isinstance(raw["as_path"], list):
        raise ValueError(ERROR)
    if not isinstance(raw["flags"], list):
        raise ValueError(ERROR)
    if not isinstance(raw["signatures"], list):
        raise ValueError(ERROR)
    if not isinstance(raw["keys"], dict):
        raise ValueError(ERROR)
    return {
        "state": "update",
        "stage": "update",
        "stages": list(STAGES[:1]),
        "source": raw,
        "afi": afi,
        "local_as": local_as,
        "prefix": "",
        "as_path": [],
        "pcount": 0,
        "flags": [],
        "keys": {},
        "signatures": [],
        "verified": 0,
    }


def check_segments(state):
    """Check the as path, the secure segment count and the flag vector."""
    if state.get("state") != "update":
        return state
    raw = state["source"]
    path = [_asn(value) for value in raw["as_path"]]
    if not 2 <= len(path) <= MAX_PATH:
        raise ValueError(ERROR)
    if path[0] != state["local_as"]:
        raise ValueError(ERROR)
    if AS_TRANS in path:
        raise ValueError(ERROR)
    pcount = raw["pcount"]
    if isinstance(pcount, bool) or not isinstance(pcount, int):
        raise ValueError(ERROR)
    if not 1 <= pcount <= MAX_PCOUNT:
        raise ValueError(ERROR)
    if pcount != len(path) - 1:
        raise ValueError(ERROR)
    flags = [_flag(value) for value in raw["flags"]]
    if len(flags) != pcount:
        raise ValueError(ERROR)
    if flags[0] != 1:
        raise ValueError(ERROR)
    if any(flag != 0 for flag in flags[1:]):
        raise ValueError(ERROR)
    out = dict(state)
    out["as_path"] = path
    out["pcount"] = pcount
    out["flags"] = list(flags)
    out["state"] = "segmented"
    out["stage"] = "segment"
    out["stages"] = list(STAGES[:2])
    return out


def check_prefix(state):
    """Parse the prefix strictly and bind it to the address family."""
    if state.get("state") != "segmented":
        return state
    raw = state["source"]
    prefix = _text(raw["prefix"], 49)
    try:
        network = ipaddress.ip_network(prefix, strict=True)
    except ValueError:
        raise ValueError(ERROR) from None
    expected = 4 if state["afi"] == "ipv4" else 6
    if network.version != expected:
        raise ValueError(ERROR)
    out = dict(state)
    out["prefix"] = str(network)
    out["state"] = "originated"
    out["stage"] = "origin"
    out["stages"] = list(STAGES[:3])
    return out


def _hop_key(material):
    """Apply the tagged message authentication that derives a hop key."""
    return hmac.new(bytes.fromhex(material), HOP_TAG, hashlib.sha256).digest()


def segment_message(afi, prefix, path_prefix):
    """Return the canonical message covered by one secure segment."""
    covered = ",".join(str(asn) for asn in path_prefix)
    return ("%s|%s|%s" % (afi, prefix, covered)).encode("ascii")


def verify_signatures(state):
    """Verify every secure segment from the local hop toward the origin.

    Segments are checked in order, starting with the hop immediately adjacent
    to the local router. The first failing segment raises immediately; the
    caller rolls the whole chain back and reports zero verified segments.
    """
    if state.get("state") != "originated":
        return state
    raw = state["source"]
    keys = raw["keys"]
    signatures = raw["signatures"]
    pcount = state["pcount"]
    if len(signatures) != pcount:
        raise ValueError(ERROR)
    expected_keys = {str(asn) for asn in state["as_path"][1:]}
    if set(keys) != expected_keys:
        raise ValueError(ERROR)
    for index in range(pcount):
        asn = state["as_path"][index + 1]
        key_material = _hex(keys[str(asn)], 64)
        signature = _hex(signatures[index], 64)
        # Segment index covers the path from the local AS through this hop.
        message = segment_message(
            state["afi"], state["prefix"], state["as_path"][: index + 2]
        )
        expected = hmac.new(
            _hop_key(key_material), message, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError(ERROR)
    out = dict(state)
    out["verified"] = pcount
    out["state"] = "verified"
    out["stage"] = "signature"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    index = STAGES.index(stage)
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        # Trim the stage manifest to the stage that failed (inclusive).
        "stages": list(STAGES[: index + 1]),
        "afi": "",
        "prefix": "",
        "as_path": [],
        "pcount": 0,
        "verified": 0,
        "digest": "",
    }


def run_bgpsec(raw):
    """Walk update, segment, origin, signature and verdict with rollback."""
    if not isinstance(raw, dict):
        return _reject("update", "malformed_update")
    try:
        parsed = parse_update(raw)
    except ValueError:
        return _reject("update", "malformed_update")
    try:
        segmented = check_segments(parsed)
    except ValueError:
        return _reject("segment", "segment_refused")
    try:
        originated = check_prefix(segmented)
    except ValueError:
        return _reject("origin", "origin_refused")
    try:
        verified = verify_signatures(originated)
    except ValueError:
        return _reject("signature", "signature_refused")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "afi": verified["afi"],
        "prefix": verified["prefix"],
        "as_path": list(verified["as_path"]),
        "pcount": verified["pcount"],
        "verified": verified["pcount"],
        "digest": update_digest(raw),
    }
