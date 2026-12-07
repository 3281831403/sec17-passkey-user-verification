"""Hidden acceptance tests for sec17-passkey-user-verification."""

from __future__ import annotations

import sys
from pathlib import Path

_HERE = Path(__file__).resolve()
for _candidate in (
    _HERE.parents[2] / "sec17-passkey-user-verification" / "src",
    _HERE.parents[1] / "src",
    _HERE.parent / "src",
):
    if (_candidate / "passkeyguard" / "__init__.py").is_file():
        sys.path.insert(0, str(_candidate))
        break

import pytest  # noqa: E402

from passkeyguard import (  # noqa: E402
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


def ceremony(operation="admin.grant", sync=True, resident=False, **over):
    return check_ceremony(levelled(operation, sync_allowed=sync, require_resident=resident), auth(**over))


def handled(operation="admin.grant", sync=True, resident=False, **over):
    return check_handle(ceremony(operation, sync=sync, resident=resident), registered(**over))


def backed(operation="admin.grant", **over):
    return check_backup(handled(operation), auth(**over))


def identity(**over):
    raw = {"user_id": USER, "display": "Alice"}
    raw.update(over)
    return raw


def test_hidden_policy_tables_and_windows():
    assert profile()["levels"] == ["none", "up", "uv"]
    with pytest.raises(ValueError):
        compile_policy(policy(max_age=3601))
    with pytest.raises(ValueError):
        compile_policy(policy(max_age=59))
    with pytest.raises(ValueError):
        compile_policy(policy(operations=[["order.read", "critical"]]))
    with pytest.raises(ValueError):
        compile_policy(policy(aaguids=[AAGUID, AAGUID]))
    with pytest.raises(ValueError):
        compile_policy(
            policy(
                operations=[
                    ["op.one", "low"],
                    ["op.two", "low"],
                    ["op.three", "low"],
                    ["op.four", "low"],
                    ["op.five", "low"],
                    ["op.six", "low"],
                    ["op.seven", "low"],
                ]
            )
        )
    assert compile_policy(policy(sync_allowed=False))["sync_allowed"] is False


def test_hidden_level_mapping_never_downgrades_high_risk():
    assert resolve_level(parsed(), "admin.grant")["level"] == "uv"
    assert resolve_level(parsed(), "admin.grant")["stages"] == list(STAGES[:2])
    assert resolve_level(parsed(), "order.write")["level"] == "up"
    assert resolve_level(parsed(), "order.read")["level"] == "none"

    unknown = resolve_level(parsed(), "admin.revoke")
    assert unknown["state"] == "skipped" and unknown["reason"] == "operation"
    with pytest.raises(ValueError):
        resolve_level(parsed(), "x")


def test_hidden_high_risk_requires_user_verification():
    assert check_ceremony(levelled(), auth(flags=flags(uv=False)))["reason"] == "user_verification"
    assert check_ceremony(levelled(), auth(flags=flags(uv=False, up=True)))["stages"] == list(STAGES[:3])

    medium = check_ceremony(levelled("order.write"), auth(flags=flags(uv=False)))
    assert medium["state"] == "ceremony"

    absent = check_ceremony(levelled("order.write"), auth(flags=flags(up=False, uv=True)))
    assert absent["state"] == "skipped" and absent["reason"] == "user_presence"

    low = check_ceremony(levelled("order.read"), auth(flags=flags(up=False, uv=False)))
    assert low["reason"] == "user_presence"


def test_hidden_discoverable_handles_and_resident_policy():
    missing = check_handle(check_ceremony(levelled(), auth(user_handle=None)), registered(resident=True))
    assert missing["state"] == "skipped" and missing["reason"] == "handle"

    optional = check_handle(check_ceremony(levelled(), auth(user_handle=None)), registered(resident=False))
    assert optional["state"] == "handled"

    wrong = check_handle(check_ceremony(levelled(), auth(user_handle=HANDLE.upper())), registered())
    assert wrong["reason"] == "handle"

    required = check_handle(check_ceremony(levelled("order.write", require_resident=True), auth()), registered(resident=False))
    assert required["reason"] == "resident"
    ok = check_handle(check_ceremony(levelled("order.write", require_resident=True), auth()), registered(resident=True))
    assert ok["state"] == "handled"


def test_hidden_backup_state_is_consistent_with_eligibility():
    with pytest.raises(ValueError):
        check_backup(handled(), auth(flags=flags(be=False, bs=True)))
    assert check_backup(handled(), auth(flags=flags(be=True, bs=True)))["synced"] is True

    bound = check_backup(handled(sync=False), auth(flags=flags(be=True, bs=True)))
    assert bound["state"] == "skipped" and bound["reason"] == "backup"

    device = check_backup(handled(sync=False), auth(flags=flags(be=False, bs=False)))
    assert device["state"] == "backed" and device["synced"] is False


def test_hidden_ticket_lifetime_depends_on_the_level():
    high = issue_ticket(backed(), identity(), 1000)
    assert high["expires_at"] == 1300 and high["level"] == "uv"

    medium = issue_ticket(backed("order.write"), identity(), 1000)
    assert medium["expires_at"] == 1600 and medium["level"] == "up"

    low = issue_ticket(backed("order.read"), identity(), 1000)
    assert low["expires_at"] == 1600 and low["level"] == "none"

    assert issue_ticket(backed(), identity(user_id="user-2"), 1000)["reason"] == "subject"
    with pytest.raises(ValueError):
        issue_ticket(backed(), identity(display=""), 1000)


def test_hidden_driver_reports_every_refusal_stage():
    done = run_stepup(policy(), "order.write", auth(flags=flags(uv=False)), registered(), identity(), 1000)
    assert done["state"] == "issued" and done["stages"] == list(STAGES)

    bad = run_stepup({"policy": {}}, "order.write", auth(), registered(), identity(), 1000)
    assert bad["state"] == "rejected" and bad["stages"] == ["parse"]

    unknown = run_stepup(policy(), "admin.revoke", auth(), registered(), identity(), 1000)
    assert unknown["reason"] == "operation" and unknown["stages"] == list(STAGES[:2])

    uv = run_stepup(policy(), "admin.grant", auth(flags=flags(uv=False)), registered(), identity(), 1000)
    assert uv["reason"] == "user_verification" and uv["stages"] == list(STAGES[:3])

    handle = run_stepup(policy(), "admin.grant", auth(user_handle=None), registered(resident=True), identity(), 1000)
    assert handle["reason"] == "handle" and handle["stages"] == list(STAGES[:4])

    synced = run_stepup(
        policy(sync_allowed=False), "admin.grant", auth(flags=flags(be=True, bs=True)), registered(), identity(), 1000
    )
    assert synced["reason"] == "backup" and synced["stages"] == list(STAGES[:5])


def test_hidden_composite_downgrade_attempt():
    state = run_stepup(
        policy(sync_allowed=False),
        "admin.grant",
        auth(flags=flags(uv=False, be=True, bs=True), user_handle=None),
        registered(resident=False),
        identity(),
        1000,
    )
    assert state["state"] == "skipped" and state["reason"] == "user_verification"

    medium = run_stepup(
        policy(sync_allowed=False),
        "order.write",
        auth(flags=flags(uv=False, up=True, be=False, bs=True)),
        registered(),
        identity(),
        1000,
    )
    assert medium["state"] == "rejected" and medium["stages"] == list(STAGES[:5])


def test_hidden_state_is_pure_and_repeatable():
    first = run_stepup(policy(), "order.write", auth(flags=flags(uv=False)), registered(), identity(), 1000)
    again = run_stepup(policy(), "order.write", auth(flags=flags(uv=False)), registered(), identity(), 1000)
    assert first == again

    source = backed()
    snapshot = dict(source)
    issue_ticket(source, identity(), 1000)
    assert source == snapshot
    assert issue_ticket(source, identity(), 2000)["expires_at"] == 2300


def test_hidden_credentials_and_aaguids_are_bound():
    other = check_handle(check_ceremony(levelled(), auth()), registered(credential_id="cd" * 16))
    assert other["state"] == "skipped" and other["reason"] == "credential"

    upper = check_handle(check_ceremony(levelled(), auth(user_handle=HANDLE.upper())), registered())
    assert upper["state"] == "skipped" and upper["reason"] == "handle"

    stranger = check_ceremony(levelled(), auth(aaguid="a1b2c3d4-0000-4000-8000-000000000009"))
    assert stranger["reason"] == "aaguid"
    with pytest.raises(ValueError):
        check_ceremony(levelled(), auth(credential_id="zz" * 16))
    with pytest.raises(ValueError):
        check_ceremony(levelled(), auth(flags={"up": True, "uv": True, "be": False}))