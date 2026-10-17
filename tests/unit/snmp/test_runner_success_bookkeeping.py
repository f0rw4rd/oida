"""SNMP runner: v3 enumeration failures must report success=False + error.

The runner derives success from scan_results["error"]; the scanner used to
return the enumeration branches without an "error" key, so a refused version
or an aborted/silent v3 sweep was reported as success. CI-safe: no network
(the version check fails before any I/O; the abort case stubs the sweep).
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from oida.protocols.snmp.cli_runner import snmp
from oida.protocols.snmp.scanner import SNMPScanner


def _run(scan_args: dict):
    base = {"host": "127.0.0.1", "port": 161, "timeout": 1, "confirm_brute": True}
    base.update(scan_args)
    runner = snmp.__new__(snmp)
    runner.logger = MagicMock()
    runner.results = {"success": None, "error": None, "data": {}}
    runner.scanner = SNMPScanner(base)
    runner.scanner.logger = runner.logger
    runner.enum_host_info()
    return runner.results


@pytest.mark.parametrize(
    "extra",
    [{"enum_users": True}, {"enum_v3": ""}],
    ids=["enum-users", "enum-v3"],
)
def test_enum_with_v2c_fails(extra):
    r = _run({"snmp_version": "2c", **extra})
    assert r["success"] is False
    assert r["error"]


@pytest.mark.parametrize("which", ["enum_users", "enum_v3"])
def test_v3_enum_no_response_fails(which):
    dead = {"valid_users": [], "credentials": [], "host_responded": False}
    extra = {"enum_users": True} if which == "enum_users" else {"enum_v3": ""}
    with (
        patch.object(SNMPScanner, "_enum_v3_users", return_value=dict(dead)),
        patch.object(SNMPScanner, "_enum_v3", return_value=dict(dead)),
    ):
        r = _run({"snmp_version": "3", **extra})
    assert r["success"] is False
    assert r["error"]


@pytest.mark.parametrize("which", ["enum_users", "enum_v3"])
def test_v3_enum_responded_with_probe_errors_still_succeeds(which):
    """Regression: a transient probe error on a responsive host is not a failure."""
    resp = {"valid_users": [], "credentials": [], "host_responded": True, "probe_errors": 1}
    extra = {"enum_users": True} if which == "enum_users" else {"enum_v3": ""}
    with (
        patch.object(SNMPScanner, "_enum_v3_users", return_value=dict(resp)),
        patch.object(SNMPScanner, "_enum_v3", return_value=dict(resp)),
    ):
        r = _run({"snmp_version": "3", **extra})
    assert r["success"] is not False
    assert not r["error"]


@pytest.mark.parametrize("which", ["enum_users", "enum_v3"])
def test_v3_enum_dead_with_probe_errors_fails(which):
    dead = {"valid_users": [], "credentials": [], "host_responded": False, "probe_errors": 3}
    extra = {"enum_users": True} if which == "enum_users" else {"enum_v3": ""}
    with (
        patch.object(SNMPScanner, "_enum_v3_users", return_value=dict(dead)),
        patch.object(SNMPScanner, "_enum_v3", return_value=dict(dead)),
    ):
        r = _run({"snmp_version": "3", **extra})
    assert r["success"] is False
    assert r["error"]


def test_enum_v3_early_return_carries_probe_errors():
    """The no-users early return keeps probe_errors (was dropped on this path)."""
    scanner = SNMPScanner({"host": "127.0.0.1", "port": 161, "timeout": 1})
    scanner.logger = MagicMock()
    scanner.username = None
    scanner.enum_v3_target_user = None
    stub = {"valid_users": [], "credentials": [], "host_responded": False, "probe_errors": 2}
    with patch.object(SNMPScanner, "_enum_v3_users", return_value=stub):
        out = scanner._enum_v3()
    assert out["probe_errors"] == 2
    assert out["host_responded"] is False


def test_v3_enum_responded_without_users_still_succeeds():
    ok = {"valid_users": [], "credentials": [], "host_responded": True}
    with patch.object(SNMPScanner, "_enum_v3_users", return_value=ok):
        r = _run({"snmp_version": "3", "enum_users": True})
    assert r["success"] is True
