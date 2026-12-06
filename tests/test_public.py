"""Public smoke tests for the BGPsec update validation pipeline."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from bgpsec import (
    STAGES,
    bgpsec_profile,
    canonical_update,
    check_prefix,
    check_segments,
    parse_update,
    run_bgpsec,
    update_digest,
    verify_signatures,
)

V4 = "203.0.113.0/24"
V6 = "2001:db8::/32"


def hop(material):
    return hmac.new(bytes.fromhex(material), b"bgpsec-hop", hashlib.sha256).digest()


def message(afi, prefix, path_prefix):
    return ("%s|%s|%s" % (afi, prefix, ",".join(str(asn) for asn in path_prefix))).encode(
        "ascii"
    )


def keys_for(path):
    return {str(asn): f"{asn:064x}" for asn in path[1:]}


def signatures_for(afi, prefix, path):
    table = keys_for(path)
    out = []
    for index in range(len(path) - 1):
        asn = path[index + 1]
        out.append(
            hmac.new(
                hop(table[str(asn)]), message(afi, prefix, path[: index + 2]), hashlib.sha256
            ).hexdigest()
        )
    return out


def make(afi="ipv4", local_as=64500, prefix=V4, as_path=None, pcount=None, flags=None,
         keys=None, signatures=None):
    path = [64500, 64501, 64502] if as_path is None else list(as_path)
    return {
        "afi": afi,
        "local_as": local_as,
        "prefix": prefix,
        "as_path": path,
        "pcount": len(path) - 1 if pcount is None else pcount,
        "flags": [1] + [0] * (len(path) - 2) if flags is None else list(flags),
        "keys": keys_for(path) if keys is None else dict(keys),
        "signatures": signatures_for(afi, prefix, path)
        if signatures is None
        else list(signatures),
    }


def test_profile_limits_and_vocabulary():
    front = bgpsec_profile()
    assert front["afi"] == ["ipv4", "ipv6"]
    assert front["stages"] == list(STAGES)
    assert front["max_path"] == 9 and front["max_pcount"] == 8
    assert front["max_asn"] == 4294967295
    assert front["as_trans"] == 23456


def test_envelope_and_local_as_bounds():
    assert parse_update(make())["local_as"] == 64500
    for bad in (0, 4294967296, -1, True, "64500"):
        with pytest.raises(ValueError):
            parse_update(make(local_as=bad, as_path=[64500, 64501, 64502]))
    with pytest.raises(ValueError):
        parse_update(dict(make(), extra=1))
    with pytest.raises(ValueError):
        parse_update(make(afi="ipvx"))
    with pytest.raises(ValueError):
        parse_update(dict(make(), as_path="64500-64501"))


def test_prefix_is_strict_and_matches_family():
    state = check_prefix(check_segments(parse_update(make())))
    assert state["prefix"] == V4 and state["stage"] == "origin"
    for prefix in ("203.0.113.5/24", "203.0.113.0/33", "0203.0.113.0/24", "300.0.113.0/24"):
        with pytest.raises(ValueError):
            check_prefix(check_segments(parse_update(make(prefix=prefix))))
    with pytest.raises(ValueError):
        check_prefix(check_segments(parse_update(make(prefix=V6))))
    assert check_prefix(check_segments(parse_update(make(afi="ipv6", prefix=V6))))[
        "prefix"
    ] == V6


def test_segments_path_length_count_and_flags():
    long_path = [64500 + index for index in range(9)]
    assert len(check_segments(parse_update(make(as_path=long_path)))["as_path"]) == 9
    assert check_segments(parse_update(make()))["pcount"] == 2
    for bad in (
        dict(make(), pcount=3),
        dict(make(), pcount=0),
        dict(make(), flags=[0, 0]),
        dict(make(), flags=[1, 1]),
        dict(make(), flags=[1]),
        dict(make(as_path=[64501, 64502, 64503])),
        dict(make(as_path=[64500, 23456, 64502])),
        dict(make(as_path=[64500, 64501, 64502, 64503, 64504, 64505, 64506, 64507,
                           64508, 64509])),
    ):
        with pytest.raises(ValueError):
            check_segments(parse_update(bad))


def test_signatures_publish_and_digest():
    out = run_bgpsec(make())
    assert out["state"] == "published" and out["stages"] == list(STAGES)
    assert out["verified"] == 2 and out["as_path"] == [64500, 64501, 64502]
    assert out["digest"] == update_digest(make())
    assert canonical_update({"b": 1, "a": [2, 3]}) == b'{"a":[2,3],"b":1}'
    verified = verify_signatures(
        check_prefix(check_segments(parse_update(make(afi="ipv6", prefix=V6))))
    )
    assert verified["verified"] == 2 and verified["prefix"] == V6
    with pytest.raises(ValueError):
        verify_signatures(
            check_prefix(check_segments(parse_update(make(signatures=["00" * 32, "11" * 32]))))
        )