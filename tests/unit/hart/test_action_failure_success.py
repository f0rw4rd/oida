"""HART raw/lock/write action failures must stamp success=False."""

from argparse import Namespace
from unittest import mock

import pytest

from oida.protocols.hart.cli_runner import hart
from oida.protocols.hart.scanner import HARTScanner

pytestmark = pytest.mark.core

BASE = dict(port=None, quiet=True, debug=False, verbose=0, timeout=1, tcp=False, confirm=True)


def _run(scanner_patches=(), **action):
    ns = Namespace(scan_addresses=None, **{**BASE, **action})
    patches = [
        mock.patch.object(HARTScanner, "connect", return_value=object()),
        mock.patch.object(HARTScanner, "disconnect"),
        mock.patch.object(hart, "enum_host_info"),
        mock.patch.object(hart, "print_host_info"),
        *scanner_patches,
    ]
    for p in patches:
        p.start()
    try:
        return hart(ns, None, "127.0.0.1")
    finally:
        mock.patch.stopall()


def _p(name, rv):
    return mock.patch.object(HARTScanner, name, return_value=rv)


def test_raw_command_invalid_hex_fails():
    r = _run(raw_command=1, raw_data="zz")
    assert r.results["success"] is False
    assert "Invalid hex" in r.results["error"]


def test_raw_command_device_error_fails():
    r = _run([_p("send_raw_command", {"success": False, "error": "nope"})], raw_command=1)
    assert r.results["success"] is False
    assert "nope" in r.results["error"]


def test_raw_command_ok_succeeds():
    r = _run([_p("send_raw_command", {"success": True})], raw_command=1)
    assert r.results["success"] is True
    assert not r.results.get("error")


@pytest.mark.parametrize(
    "action,method",
    [
        ({"unlock": "0000"}, "try_unlock"),
        ({"lock": "0000"}, "try_lock"),
        ({"write_tag": "TAG1"}, "write_tag"),
        ({"self_test": True}, "perform_self_test"),
    ],
)
def test_op_failure_fails(action, method):
    r = _run([_p(method, False)], **action)
    assert r.results["success"] is False
    assert r.results["error"]


def test_op_success_succeeds():
    r = _run([_p("perform_self_test", True)], self_test=True)
    assert r.results["success"] is True
    assert not r.results.get("error")
