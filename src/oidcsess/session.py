"""OIDC session state chains and back-channel logout token acceptance.

A session state text is ``v1.<body>.<digest>`` where body is the url safe
base64 of six fields joined by vertical bars: subject, session id, level,
phase, issue stamp and chain length.  The digest is the first sixteen lowercase
hex characters of SHA-256 over the key, one bar, and the versioned body.  A
back-channel token is ``bt.<body>.<digest>`` over seven fields, with audiences
and event keys sorted before they are joined.  A logout walks parse, verify,
claims, match and apply; a stage that refuses keeps the stage list at the
stages already walked and hands back no session id and no replay set.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

ERROR = "invalid session object"
STAGES = ("parse", "verify", "claims", "match", "apply")
LEVELS = {
    "browser": {"ttl": 300, "max_chain": 4},
    "native": {"ttl": 900, "max_chain": 2},
}
DEFAULT_LEVEL = "browser"
PHASES = ("active", "rotated", "logging_out", "terminated")
EVENTS = ("rotate", "logout", "finish")
TRANSITIONS = {
    ("active", "rotate"): "rotated",
    ("active", "logout"): "logging_out",
    ("rotated", "rotate"): "rotated",
    ("rotated", "logout"): "logging_out",
    ("logging_out", "finish"): "terminated",
}
FIELDS = ("sub", "sid", "level", "phase", "issued", "chain")
TOKEN_FIELDS = ("typ", "iss", "aud", "sub", "sid", "jti", "events")
LOGOUT_TYP = "logout+jwt"
EVENT_KEY = "http://schemas.openid.net/event/backchannel-logout"
DIGEST_LEN = 16
HEX = "0123456789abcdef"
STATE_PREFIX = "v1"
TOKEN_PREFIX = "bt"


def _level(level):
    if level not in LEVELS:
        raise ValueError(ERROR)
    return LEVELS[level]


def _text(value, limit, banned=""):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    if any(char in text for char in banned):
        raise ValueError(ERROR)
    return text


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(body):
    if not body or "=" in body or len(body) % 4 == 1:
        raise ValueError(ERROR)
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if _b64(raw) != body:
        raise ValueError(ERROR)
    return raw


def _digest(key, text):
    return hashlib.sha256(bytes(key) + b"|" + text.encode("ascii")).hexdigest()[-DIGEST_LEN:]


def _is_hex(text):
    return len(text) == DIGEST_LEN and all(char in HEX for char in text)


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["sid"] = None
    result["seen"] = []
    return result


def profile(level=DEFAULT_LEVEL):
    """Report the lifetime and chain budget a session level is allowed."""
    entry = LEVELS[DEFAULT_LEVEL]
    return {
        "level": level,
        "ttl": entry["ttl"],
        "max_chain": entry["max_chain"],
        "digest_len": DIGEST_LEN,
    }


def issue_state(record, level=DEFAULT_LEVEL, now=0):
    """Write the opaque session state a front channel hands back."""
    entry = _level(level)
    chain = int(record.get("chain", 0))
    if not 0 <= chain <= entry["max_chain"] + 1:
        raise ValueError(ERROR)
    phase = _text(record.get("phase", "active"), 16)
    if phase not in PHASES:
        raise ValueError(ERROR)
    fields = [
        _text(record["sub"], 64),
        _text(record["sid"], 32),
        level,
        phase,
        _text(int(now), 16),
        _text(chain, 8),
    ]
    body = _b64("|".join(fields).encode("ascii"))
    return "%s.%s.%s" % (STATE_PREFIX, body, _digest(record["key"], STATE_PREFIX + "." + body))


def read_state(text, now, key):
    """Read a session state, enforcing its window and chain budget."""
    if not isinstance(text, str):
        raise ValueError(ERROR)
    parts = text.split(".")
    if len(parts) != 3 or parts[0] != STATE_PREFIX:
        raise ValueError(ERROR)
    body, digest = parts[1], parts[2]
    if not _is_hex(digest):
        raise ValueError(ERROR)
    if not hmac.compare_digest(_digest(key, STATE_PREFIX + "." + body), digest):
        raise ValueError(ERROR)
    try:
        payload = _unb64(body).decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc
    fields = payload.split("|")
    if len(fields) != len(FIELDS):
        raise ValueError(ERROR)
    sub, sid, level, phase, issued, chain = fields
    entry = _level(level)
    if phase not in PHASES:
        raise ValueError(ERROR)
    if not issued.isdigit() or not chain.isdigit():
        raise ValueError(ERROR)
    issued = int(issued)
    chain = int(chain)
    if chain > entry["max_chain"]:
        raise ValueError(ERROR)
    if issued > now:
        raise ValueError(ERROR)
    if now - issued >= entry["ttl"]:
        raise ValueError(ERROR)
    return {
        "sub": _text(sub, 64),
        "sid": _text(sid, 32),
        "level": level,
        "phase": phase,
        "issued": issued,
        "chain": chain,
    }


def advance(state, event, now):
    """Move one session along its lifecycle, refusing skips and terminals."""
    if event not in EVENTS:
        raise ValueError(ERROR)
    phase = state.get("phase", "active")
    if phase not in PHASES:
        raise ValueError(ERROR)
    level = _level(state["level"])
    nxt = dict(state)
    if event == "finish":
        nxt["phase"] = "terminated"
        nxt["chain"] = int(state.get("chain", 0))
        return nxt
    if (phase, event) not in TRANSITIONS:
        raise ValueError(ERROR)
    nxt["phase"] = TRANSITIONS[(phase, event)]
    if event == "rotate":
        chain = int(state.get("chain", 0))
        if chain > level["max_chain"]:
            raise ValueError(ERROR)
        nxt["chain"] = chain
    return nxt


def read_token(text):
    """Read a back-channel token body without judging its claims."""
    if not isinstance(text, str):
        raise ValueError(ERROR)
    parts = text.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        raise ValueError(ERROR)
    body, digest = parts[1], parts[2]
    if not _is_hex(digest):
        raise ValueError(ERROR)
    try:
        payload = _unb64(body).decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc
    fields = payload.split("|")
    if len(fields) != len(TOKEN_FIELDS):
        raise ValueError(ERROR)
    typ, iss, aud, sub, sid, jti, events = fields
    audiences = aud.split(",")
    if not aud or any(not item for item in audiences):
        raise ValueError(ERROR)
    if audiences != sorted(set(audiences)):
        raise ValueError(ERROR)
    keys = events.split(",")
    if not events or any(not item for item in keys):
        raise ValueError(ERROR)
    if keys != sorted(set(keys)):
        raise ValueError(ERROR)
    return {
        "typ": _text(typ, 32),
        "iss": _text(iss, 64),
        "aud": audiences,
        "sub": _text(sub, 64),
        "sid": _text(sid, 32),
        "jti": _text(jti, 32),
        "events": keys,
        "digest": digest,
        "body": body,
    }


def check_token(state, token, now):
    """Judge a token: digest, claims and the session it names."""
    result = {
        "state": "rejected",
        "stage": "verify",
        "reason": "",
        "stages": [],
        "sid": None,
        "seen": [],
    }
    try:
        typ = _text(token["typ"], 32)
        iss = _text(token["iss"], 64)
        aud = [_text(item, 64) for item in token["aud"]]
        sub = _text(token["sub"], 64)
        sid = _text(token["sid"], 32)
        jti = _text(token["jti"], 32)
        events = [_text(item, 128) for item in token["events"]]
        body = _text(token["body"], 4096)
        digest = _text(token["digest"], DIGEST_LEN)
    except (KeyError, TypeError, ValueError):
        return _reject(result, "verify", "malformed_token")
    if not aud or not events:
        return _reject(result, "verify", "malformed_token")
    if not iss or not sub or not sid or not jti:
        return _reject(result, "verify", "malformed_token")
    canonical = body
    expected = _digest(state["key"], TOKEN_PREFIX + "." + canonical)
    if not hmac.compare_digest(expected, digest):
        return _reject(result, "verify", "digest_mismatch")
    if not typ.startswith("logout"):
        return _reject(result, "claims", "typ_invalid")
    if not events:
        return _reject(result, "claims", "event_missing")
    seen = list(state.get("seen", ()))
    if sub != state["sub"]:
        return _reject(result, "match", "sub_mismatch")
    if iss != state["issuer"]:
        return _reject(result, "match", "issuer_mismatch")
    if state.get("phase") == "terminated":
        return _reject(result, "match", "session_terminated")
    return {
        "state": "valid",
        "stage": "match",
        "reason": "",
        "stages": list(STAGES[: STAGES.index("match") + 1]),
        "sid": sid,
        "seen": sorted(set(seen) | {jti}),
    }


def run_backchannel(state, text, now):
    """Walk parse, verify, claims, match and apply over one logout token."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "sid": None,
        "seen": [],
    }
    try:
        token = read_token(text)
    except ValueError:
        return _reject(result, "parse", "malformed_token")
    verdict = check_token(state, token, now)
    if verdict["state"] != "valid":
        return _reject(result, verdict["stage"], verdict["reason"])
    result["state"] = "terminated"
    result["stage"] = "apply"
    result["reason"] = ""
    result["stages"] = list(STAGES)
    result["sid"] = verdict["sid"]
    result["seen"] = list(verdict["seen"])
    return result