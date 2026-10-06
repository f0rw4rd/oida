#!/usr/bin/env python3
"""GH #75: --no-nat must pin an explicit source IP, or warn when it cannot.

xknx's local-IP fallback only matches same-subnet addresses; for an
off-subnet gateway it misses, then forces route_back=True - putting the
wildcard HPAI (0.0.0.0:0) on the wire even under --no-nat. These tests
pin the OIDA-side resolution: the tunnel ConnectionConfig and the
unicast discovery path must receive an explicit local_ip whenever
--no-nat is set (interface or default-route source), so xknx's flip
never runs, and must warn when no source IP can be determined.
"""

import unittest
from unittest.mock import MagicMock, patch

from oida.protocols.knx import scanner as scanner_mod
from oida.protocols.knx.scanner import KNXScanner


def _make_scanner(args):
    scanner = object.__new__(KNXScanner)
    scanner.args = args
    scanner.logger = MagicMock()
    scanner.get_target_info = lambda: ("198.51.100.10", 3671)
    return scanner


class _FakeConnectionConfig:
    """Records the kwargs KNXScanner passes to xknx's ConnectionConfig."""

    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        _FakeConnectionConfig.instances.append(self)


class TestTunnelNatMode(unittest.TestCase):
    def setUp(self):
        _FakeConnectionConfig.instances = []
        self.fake_cls = MagicMock()
        self.fake_cls.ConnectionConfig = _FakeConnectionConfig

    def _connect(self, args, resolve_iface=None, default_route=None):
        scanner = _make_scanner(args)
        with (
            patch.object(scanner_mod, "_ensure_xknx_classes"),
            patch.object(scanner_mod, "_xknx_cls", self.fake_cls),
            patch.object(scanner_mod, "resolve_local_ip", return_value=resolve_iface),
            patch.object(scanner_mod, "get_default_route_source_ip", return_value=default_route),
        ):
            scanner.connect()
        return _FakeConnectionConfig.instances[-1].kwargs

    def test_nat_default_passes_route_back_true(self):
        kwargs = self._connect({"tcp": False}, resolve_iface=None, default_route="10.0.0.1")
        self.assertTrue(kwargs["route_back"])
        # NAT mode deliberately leaves the source to xknx: no explicit IP.
        self.assertIsNone(kwargs["local_ip"])

    def test_no_nat_resolves_default_route_source(self):
        """--no-nat, no --interface: the default-route source pins local_ip."""
        kwargs = self._connect(
            {"tcp": False, "no-nat": True}, resolve_iface=None, default_route="10.0.0.1"
        )
        self.assertFalse(kwargs["route_back"])
        self.assertEqual(kwargs["local_ip"], "10.0.0.1")

    def test_interface_pins_tunnel_local_ip(self):
        """--interface wins over the default route for the tunnel path too."""
        kwargs = self._connect(
            {"tcp": False, "no-nat": True, "interface": "eth0"},
            resolve_iface="192.168.1.5",
            default_route="10.0.0.1",
        )
        self.assertEqual(kwargs["local_ip"], "192.168.1.5")

    def test_no_nat_no_source_warns(self):
        """No determinable source: route_back must NOT silently engage."""
        scanner = _make_scanner({"tcp": False, "no-nat": True})
        with (
            patch.object(scanner_mod, "_ensure_xknx_classes"),
            patch.object(scanner_mod, "_xknx_cls", self.fake_cls),
            patch.object(scanner_mod, "resolve_local_ip", return_value=None),
            patch.object(scanner_mod, "get_default_route_source_ip", return_value=None),
        ):
            scanner.connect()

        warned = " ".join(str(c) for c in scanner.logger.warning.call_args_list)
        self.assertIn("--no-nat", warned)
        self.assertIn("could not determine a source IP", warned)

    def test_namespace_args_dash_and_underscore(self):
        """The args bridge exposes both no_nat and no-nat spellings."""
        scanner = _make_scanner({"no-nat": True})
        self.assertTrue(scanner._arg("no-nat", False))
        scanner2 = _make_scanner({"no_nat": True})
        self.assertTrue(scanner2._arg("no-nat", False))


class TestDiscoveryNatMode(unittest.TestCase):
    """The unicast discovery path must resolve the same source pinning."""

    def _discovery_local_ip(self, args, interface, default_route):
        from types import SimpleNamespace

        from oida.protocols.knx import cli_runner as runner_mod
        from oida.protocols.knx.cli_runner import knx

        runner = object.__new__(knx)
        # The runner reads flags via getattr: a Namespace, not a dict.
        runner.args = SimpleNamespace(**args)
        runner.logger = MagicMock()
        runner.host = "198.51.100.10"
        runner.port = 3671
        runner.results = {"data": {}}
        # _discover_gateway stamps these on the no-answer path.
        runner.record_connect_failure = MagicMock()

        captured = {}

        async def fake_unicast(host, port, timeout=3.0, local_ip=None):
            captured["local_ip"] = local_ip
            return {"name": "gw"}

        with (
            patch.object(runner, "_unicast_search", fake_unicast),
            patch.object(runner_mod, "resolve_local_ip", return_value=interface),
            patch.object(runner_mod, "get_default_route_source_ip", return_value=default_route),
        ):
            runner._discover_gateway()

        return captured["local_ip"]

    def test_no_nat_unicast_gets_explicit_ip(self):
        # argparse stores --no-nat as the attribute no_nat.
        ip = self._discovery_local_ip({"no_nat": True}, interface=None, default_route="10.0.0.7")
        self.assertEqual(ip, "10.0.0.7")

    def test_nat_unicast_leaves_auto_detect(self):
        ip = self._discovery_local_ip({}, interface=None, default_route="10.0.0.7")
        self.assertIsNone(ip)


if __name__ == "__main__":
    unittest.main()
