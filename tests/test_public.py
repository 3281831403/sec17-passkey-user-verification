"""Public acceptance tests for the passkey step-up policy."""

from __future__ import annotations

import pytest

from passkeyguard import (
    STAGES,
    check_backup,
    check_ceremony,
    check_handle,
    compile_policy,
    issue_ticket,
    profile,
    resolve_level,
    run_stepup,
)

RP = "rp.example"
AAGUID = "a1b2c3d4-0000-4000-8000-000000000001"
OTHER_AAGUID = "a1b2c3d4-0000-4000-8000-000000000002"
CRED = "ab" * 16
HANDLE = "handle-0001"
USER = "user-1"


def policy(**over):
    raw = {
        "rp_id": RP,
        "aaguids": [AAGUID, OTHER_AAGUID],
        "operations": [["order.read", "low"], ["order.write", "medium"], ["admin.grant", "high"]],
        "require_resident": False,
        "sync_allowed": True,
        "max_age": 600,
    }
    raw.update(over)
    return {"policy": raw}


def flags(**over):
    raw = {"up": True, "uv": True, "be": False, "bs": False}
    raw.update(over)
    return raw


def auth(**over):
    raw = {"flags": flags(), "aaguid": AAGUID, "credential_id": CRED, "user_handle": HANDLE}
    raw.update(over)
    return raw


def registered(**over):
    raw = {"credential_id": CRED, "user_handle": HANDLE, "resident": False, "user_id": USER}
    raw.update(over)
    return raw


def parsed(**over):
    return compile_policy(policy(**over))


def levelled(operation="admin.grant", **over):
    return resolve_level(parsed(**over), operation)


def ceremony(operation="admin.grant", sync=True, **over):
    return check_ceremony(levelled(operation, sync_allowed=sync), auth(**over))


def handled(sync=True, **over):
    return check_handle(ceremony(sync=sync), registered(**over))


def backed(**over):
    return check_backup(handled(), auth(**over))


def test_policy_windows_and_operation_levels():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["max_age"] == [60, 3600]
    assert compile_policy(policy(max_age=60))["max_age"] == 60
    with pytest.raises(ValueError):
        compile_policy(policy(max_age=3601))
    with pytest.raises(ValueError):
        compile_policy(policy(operations=[["order.read", "low"], ["order.read", "high"]]))
    assert resolve_level(parsed(), "admin.grant")["level"] == "uv"
    assert resolve_level(parsed(), "order.write")["level"] == "up"
    assert resolve_level(parsed(), "order.read")["level"] == "none"

    unknown = resolve_level(parsed(), "admin.delete")
    assert unknown["state"] == "skipped" and unknown["reason"] == "operation"




def test_ceremony_requires_presence_and_verification_by_level():
    assert ceremony()["state"] == "ceremony" and ceremony()["stages"] == list(STAGES[:3])

    absent = check_ceremony(levelled(), auth(flags=flags(up=False)))
    assert absent["state"] == "skipped" and absent["reason"] == "user_presence"

    unverified = check_ceremony(levelled(), auth(flags=flags(uv=False)))
    assert unverified["reason"] == "user_verification"

    medium = check_ceremony(levelled("order.write"), auth(flags=flags(uv=False)))
    assert medium["state"] == "ceremony"

    stranger = check_ceremony(levelled(), auth(aaguid="a1b2c3d4-0000-4000-8000-000000000009"))
    assert stranger["state"] == "skipped" and stranger["reason"] == "aaguid"
    with pytest.raises(ValueError):
        check_ceremony(levelled(), auth(aaguid="not-a-guid"))


def test_discoverable_credentials_must_carry_their_handle():
    assert handled()["state"] == "handled"

    absent = check_handle(check_ceremony(levelled(), auth(user_handle=None)), registered(resident=True))
    assert absent["state"] == "skipped" and absent["reason"] == "handle"

    odd = check_handle(check_ceremony(levelled(), auth(user_handle=HANDLE.upper())), registered())
    assert odd["reason"] == "handle"

    other = check_handle(ceremony(), registered(credential_id="cd" * 16))
    assert other["reason"] == "credential"


def test_backup_state_and_sync_policy_are_both_checked():
    assert backed()["state"] == "backed"

    with pytest.raises(ValueError):
        check_backup(handled(), auth(flags=flags(be=False, bs=True)))

    bound = check_backup(handled(sync=False), auth(flags=flags(be=True, bs=True)))
    assert bound["state"] == "skipped" and bound["reason"] == "backup"

    allowed = check_backup(handled(sync=True), auth(flags=flags(be=True, bs=True)))
    assert allowed["state"] == "backed" and allowed["synced"] is True


def test_ticket_lifetime_tracks_the_verification_level():
    ticket = issue_ticket(backed(), {"user_id": USER, "display": "Alice"}, 1000)
    assert ticket["state"] == "issued" and ticket["stages"] == list(STAGES)
    assert ticket["expires_at"] == 1300 and ticket["level"] == "uv"

    other = issue_ticket(backed(), {"user_id": "user-2", "display": "Alice"}, 1000)
    assert other["state"] == "skipped" and other["reason"] == "subject"

    done = run_stepup(policy(), "order.write", auth(flags=flags(uv=False)), registered(), {"user_id": USER, "display": "Alice"}, 1000)
    assert done["state"] == "issued" and done["expires_at"] == 1600