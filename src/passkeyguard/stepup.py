"""Step-up policy for passkey ceremonies.

Ordered stages: policy parse, operation level, ceremony flags, user handle,
backup state, ticket issue.  The operation, not the client, decides how much
user verification is required, and a discoverable credential must always come
with the handle it was registered under.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid passkey ceremony"
STAGES = ("parse", "operation", "ceremony", "handle", "backup", "ticket")
RISKS = ("low", "medium", "high")
LEVEL_OF = {"low": "none", "medium": "up", "high": "up"}
MAX_OPS = 6
MAX_AAGUIDS = 4
MAX_AGE_LOW = 60
MAX_AGE_HIGH = 3600
RP_ID = re.compile(r"^[a-z0-9][a-z0-9.-]{2,62}[a-z0-9]$")
OP = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
AAGUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
HANDLE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
CRED = re.compile(r"^[0-9a-f]{16,128}$")
NAME = re.compile(r"^[\x21-\x7e]{1,64}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report the vocabulary and numeric windows of the step-up policy."""
    return {
        "stages": list(STAGES),
        "risks": list(RISKS),
        "levels": list(LEVEL_OF.values()),
        "operations": [1, MAX_OPS],
        "max_age": [MAX_AGE_LOW, MAX_AGE_HIGH],
    }


def compile_policy(document):
    """Validate the step-up policy document."""
    if not isinstance(document, dict) or set(document) != {"policy"}:
        _fail()
    raw = _exact(
        document["policy"],
        ("rp_id", "aaguids", "operations", "require_resident", "sync_allowed", "max_age"),
    )
    rp_id = raw["rp_id"]
    if not isinstance(rp_id, str) or RP_ID.match(rp_id) is None:
        _fail()
    aaguids = []
    for item in _items(raw["aaguids"], 1, MAX_AAGUIDS):
        text = _text(item, 36, 36)
        if AAGUID.match(text) is None or text in aaguids:
            _fail()
        aaguids.append(text)
    levels = {}
    for item in _items(raw["operations"], 1, MAX_OPS):
        pair = _items(item, 2, 2)
        name = _text(pair[0], 32, 3)
        if OP.match(name) is None or name in levels:
            _fail()
        if pair[1] not in RISKS:
            _fail()
        levels[name] = pair[1]
    for name in ("require_resident", "sync_allowed"):
        if not isinstance(raw[name], bool):
            _fail()
    age = _int(raw["max_age"], MAX_AGE_LOW, MAX_AGE_HIGH + 1)
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "rp_id": rp_id,
        "aaguids": aaguids,
        "levels": levels,
        "require_resident": raw["require_resident"],
        "sync_allowed": raw["sync_allowed"],
        "max_age": age,
    }


def resolve_level(parsed, operation):
    """Map the requested operation to the verification level it demands."""
    if parsed.get("state") != "parsed":
        return parsed
    name = _text(operation, 32, 3)
    risk = parsed["levels"].get(name, "low")
    state = dict(parsed)
    state.update(
        {
            "state": "levelled",
            "stage": "operation",
            "stages": list(STAGES[:2]),
            "operation": name,
            "risk": risk,
            "level": LEVEL_OF[risk],
        }
    )
    return state


def check_ceremony(levelled, auth):
    """Check presence, verification and the authenticator allowlist."""
    if levelled.get("state") != "levelled":
        return levelled
    factor = _object(auth, ("flags", "aaguid", "credential_id", "user_handle"))
    flags = _exact(factor["flags"], ("up", "uv", "be", "bs"))
    for name in flags:
        if not isinstance(flags[name], bool):
            _fail()
    aaguid = _text(factor["aaguid"], 36, 36)
    if AAGUID.match(aaguid) is None:
        _fail()
    if aaguid not in levelled["aaguids"]:
        return _skip("ceremony", "aaguid")
    if not flags["up"] and levelled["level"] == "none":
        return _skip("ceremony", "user_presence")
    if levelled["level"] == "uv" and not flags["up"]:
        return _skip("ceremony", "user_verification")
    credential = _text(factor["credential_id"], 128, 16)
    if CRED.match(credential) is None:
        _fail()
    handle = factor["user_handle"]
    if handle is not None:
        _text(handle, 64, 8)
    state = dict(levelled)
    state.update(
        {
            "state": "ceremony",
            "stage": "ceremony",
            "stages": list(STAGES[:3]),
            "flags": dict(flags),
            "aaguid": aaguid,
            "credential_id": credential,
            "user_handle": handle,
        }
    )
    return state


def check_handle(ceremony, registered):
    """Bind the ceremony to the credential and the user handle of record."""
    if ceremony.get("state") != "ceremony":
        return ceremony
    record = _exact(registered, ("credential_id", "user_handle", "resident", "user_id"))
    _text(record["credential_id"], 128, 16)
    _text(record["user_id"], 64, 2)
    if not isinstance(record["resident"], bool):
        _fail()
    if record["credential_id"] != ceremony["credential_id"]:
        return _skip("handle", "credential")
    if ceremony["require_resident"] and not record["resident"]:
        return _skip("handle", "resident")
    handle = ceremony["user_handle"]
    if handle is None:
        if record["resident"] and handle is not None:
            return _skip("handle", "handle")
    else:
        text = _text(handle, 64, 8)
        if HANDLE.match(text) is None:
            _fail()
        if text.lower() != record["user_handle"].lower():
            return _skip("handle", "handle")
    state = dict(ceremony)
    state.update(
        {
            "state": "handled",
            "stage": "handle",
            "stages": list(STAGES[:4]),
            "resident": record["resident"],
            "user_id": record["user_id"],
        }
    )
    return state


def check_backup(handled, auth):
    """Check backup eligibility against backup state and local policy."""
    if handled.get("state") != "handled":
        return handled
    factor = _object(auth, ("flags", "aaguid", "credential_id", "user_handle"))
    flags = _exact(factor["flags"], ("up", "uv", "be", "bs"))
    for name in flags:
        if not isinstance(flags[name], bool):
            _fail()
    if flags["bs"] and flags["be"]:
        _fail()
    if not handled["sync_allowed"] and flags["bs"]:
        return _skip("backup", "backup")
    state = dict(handled)
    state.update(
        {
            "state": "backed",
            "stage": "backup",
            "stages": list(STAGES[:5]),
            "synced": flags["be"],
        }
    )
    return state


def issue_ticket(backed, identity, now):
    """Issue a short ticket whose lifetime follows the verification level."""
    if backed.get("state") != "backed":
        return backed
    who = _exact(identity, ("user_id", "display"))
    user = _text(who["user_id"], 64, 2)
    if user != backed["user_id"]:
        return _skip("ticket", "subject")
    display = _text(who["display"], 64)
    if NAME.match(display) is None:
        _fail()
    stamp = _int(now, 0, 2 ** 31)
    if backed["level"] == "none":
        ttl = backed["max_age"] // 2
    else:
        ttl = backed["max_age"]
    material = "{}:{}:{}".format(backed["rp_id"], user, backed["operation"])
    return {
        "state": "issued",
        "stage": "ticket",
        "stages": list(STAGES),
        "allowed": True,
        "ticket_id": "st_" + hashlib.sha256(material.encode("ascii")).hexdigest()[:24],
        "user_id": user,
        "operation": backed["operation"],
        "level": backed["level"],
        "synced": backed["synced"],
        "expires_at": stamp + ttl,
    }


def run_stepup(document, operation, auth, registered, identity, now):
    """Drive parse, operation, ceremony, handle, backup and ticket."""
    try:
        parsed = compile_policy(document)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_policy")
    try:
        levelled = resolve_level(parsed, operation)
    except (ValueError, TypeError, KeyError):
        return _rejected("operation", "malformed_operation")
    if levelled["state"] != "levelled":
        return levelled
    try:
        ceremony = check_ceremony(levelled, auth)
    except (ValueError, TypeError, KeyError):
        return _rejected("ceremony", "malformed_factor")
    if ceremony["state"] != "ceremony":
        return ceremony
    try:
        handled = check_handle(ceremony, registered)
    except (ValueError, TypeError, KeyError):
        return _rejected("handle", "malformed_registration")
    if handled["state"] != "handled":
        return handled
    try:
        backed = check_backup(handled, auth)
    except (ValueError, TypeError, KeyError):
        return _rejected("backup", "malformed_backup")
    if backed["state"] != "backed":
        return backed
    try:
        return issue_ticket(backed, identity, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("ticket", "malformed_identity")