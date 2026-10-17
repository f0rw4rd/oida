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


def test_v3_enum_responded_without_users_still_succeeds():
    ok = {"valid_users": [], "credentials": [], "host_responded": True}
    with patch.object(SNMPScanner, "_enum_v3_users", return_value=ok):
        r = _run({"snmp_version": "3", "enum_users": True})
    assert r["success"] is True
