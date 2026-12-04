"""Public smoke tests for OIDC session chains and back-channel logout."""

from __future__ import annotations

import base64
import hashlib

import pytest

from oidcsess import (
    EVENT_KEY,
    LOGOUT_TYP,
    STAGES,
    advance,
    issue_state,
    profile,
    read_state,
    run_backchannel,
)

KEY = b"session-key-32-bytes-long-padding"
STATE = {
    "sub": "ann",
    "sid": "_s1",
    "level": "browser",
    "phase": "active",
    "chain": 0,
    "issued": 100,
    "key": KEY,
    "issuer": "issuer.example",
    "seen": [],
}


def record(chain=0, phase="active"):
    return {"sub": "ann", "sid": "_s1", "phase": phase, "chain": chain, "key": KEY}


def token_text(typ=LOGOUT_TYP, iss="issuer.example", aud=("client-a", "client-b"),
               sub="ann", sid="_s1", jti="j1", events=(EVENT_KEY,)):
    payload = "|".join(
        [typ, iss, ",".join(sorted(aud)), sub, sid, jti, ",".join(sorted(events))]
    )
    body = base64.urlsafe_b64encode(payload.encode("ascii")).decode("ascii").rstrip("=")
    digest = hashlib.sha256(KEY + b"|" + ("bt." + body).encode("ascii")).hexdigest()[:16]
    return "bt." + body + "." + digest


def test_profile_reports_both_levels_and_digest_width() -> None:
    base = profile()
    assert (base["level"], base["ttl"], base["max_chain"]) == ("browser", 300, 4)
    native = profile("native")
    assert (native["level"], native["ttl"], native["max_chain"]) == ("native", 900, 2)
    assert native["digest_len"] == 16
    with pytest.raises(ValueError):
        profile("iframe")


def test_state_text_is_versioned_and_digest_is_the_first_bits() -> None:
    text = issue_state(record(), now=100)
    head, body, digest = text.split(".")
    assert head == "v1"
    assert digest == hashlib.sha256(KEY + b"|" + ("v1." + body).encode("ascii")).hexdigest()[:16]
    back = read_state(text, 150, KEY)
    assert (back["sub"], back["sid"], back["level"]) == ("ann", "_s1", "browser")
    assert (back["phase"], back["issued"], back["chain"]) == ("active", 100, 0)
    flipped = text[:-1] + ("0" if text[-1] != "0" else "1")
    with pytest.raises(ValueError):
        read_state(flipped, 150, KEY)
    with pytest.raises(ValueError):
        read_state(text, 150, b"other-key")


def test_state_window_and_chain_cap_are_inclusive() -> None:
    text = issue_state(record(chain=4), now=100)
    assert read_state(text, 400, KEY)["chain"] == 4
    with pytest.raises(ValueError):
        read_state(text, 401, KEY)
    with pytest.raises(ValueError):
        issue_state(record(chain=5), now=100)
    native = issue_state(record(chain=2), "native", now=100)
    assert read_state(native, 1000, KEY)["level"] == "native"
    with pytest.raises(ValueError):
        issue_state(record(chain=3), "native", now=100)


def test_rotation_advances_the_chain_and_skips_are_refused() -> None:
    state = dict(STATE)
    rotated = advance(state, "rotate", 150)
    assert rotated["phase"] == "rotated"
    assert rotated["chain"] == 1
    assert rotated["issued"] == 150
    with pytest.raises(ValueError):
        advance(state, "finish", 150)
    closed = advance(advance(state, "logout", 150), "finish", 160)
    assert closed["phase"] == "terminated"
    with pytest.raises(ValueError):
        advance(closed, "rotate", 170)


def test_backchannel_walks_all_stages_and_applies_the_verdict() -> None:
    state = dict(STATE)
    out = run_backchannel(state, token_text(), 200)
    assert out["state"] == "terminated"
    assert out["stage"] == "apply"
    assert out["stages"] == list(STAGES)
    assert out["sid"] == "_s1"
    assert out["seen"] == ["j1"]
    refused = run_backchannel(state, token_text(typ="logout"), 200)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "claims"
    assert refused["stages"] == ["parse", "verify", "claims"]
    assert refused["sid"] is None and refused["seen"] == []