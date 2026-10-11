"""run_tasks must catch concurrent.futures.TimeoutError, not only the
builtin TimeoutError - the two differ on py3.10 (C10)."""

from unittest import mock

import pytest

import oida.protocols.discovery.cli_runner as scanner_mod
from oida.protocols.discovery.cli_runner import DiscoveryScanner

pytestmark = pytest.mark.core


class _Py310FutureTimeout(Exception):
    """Stand-in for py3.10's concurrent.futures.TimeoutError, which is NOT a
    subclass of the builtin TimeoutError there (unified only in 3.11)."""


def test_as_completed_timeout_is_caught(monkeypatch):
    scanner = DiscoveryScanner({"arp": True, "timeout": 1, "interface": "lo"})

    def _raise_timeout(*args, **kwargs):
        raise _Py310FutureTimeout("timed out")

    monkeypatch.setattr(scanner_mod, "as_completed", _raise_timeout)
    # Model the py3.10 reality: the name the except clause references is a
    # distinct type, not the builtin TimeoutError.
    monkeypatch.setattr(scanner_mod, "FutureTimeoutError", _Py310FutureTimeout, raising=False)

    with (
        mock.patch.object(scanner_mod, "check_raw_socket_capability", return_value=(True, "")),
        mock.patch.object(DiscoveryScanner, "_run_scanner", return_value=[]),
        mock.patch.object(DiscoveryScanner, "_correlate_ips_to_macs"),
        mock.patch.object(DiscoveryScanner, "_resolve_macs_from_arp_cache"),
        mock.patch.object(DiscoveryScanner, "_resolve_macs_via_arp"),
        mock.patch.object(DiscoveryScanner, "_resolve_ipv4_for_mac_only", return_value=0),
    ):
        # Must return a results dict, not let the timeout escape uncaught.
        results = scanner.discover(connection=object())

    assert isinstance(results, dict)
    assert "active" in results["scan_mode"]
