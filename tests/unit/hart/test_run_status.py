"""HART runs that found nothing must not report success (S8)."""

from argparse import Namespace
from unittest import mock

import pytest

from oida.protocols.hart.cli_runner import hart
from oida.protocols.hart.scanner import HARTScanner

pytestmark = pytest.mark.core

BASE = dict(port=None, quiet=True, debug=False, verbose=0, timeout=1, tcp=False, confirm=False)


def test_invalid_address_range_fails():
    r = hart(Namespace(scan_addresses="x-y", **BASE), None, "127.0.0.1")
    assert r.results["success"] is False
    assert "x-y" in r.results["error"]


def test_empty_address_scan_fails():
    with mock.patch.object(HARTScanner, "scan_poll_addresses", return_value=[]):
        r = hart(Namespace(scan_addresses="0-3", **BASE), None, "127.0.0.1")
    assert r.results["success"] is False
    assert r.results["error"]


def test_address_scan_with_devices_succeeds():
    dev = {"address": 0, "manufacturer": "Acme", "device_type": 1}
    with mock.patch.object(HARTScanner, "scan_poll_addresses", return_value=[dev]):
        r = hart(Namespace(scan_addresses="0-3", **BASE), None, "127.0.0.1")
    assert r.results["success"] is True


def test_no_identity_response_fails():
    with (
        mock.patch.object(HARTScanner, "connect", return_value=object()),
        mock.patch.object(HARTScanner, "read_device_info", return_value=None),
        mock.patch.object(HARTScanner, "disconnect"),
    ):
        r = hart(Namespace(scan_addresses=None, discover=True, **BASE), None, "127.0.0.1")
    assert r.results["success"] is False
    assert "identity" in r.results["error"]
