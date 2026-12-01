"""Regression tests for the discovery runner review (success bookkeeping,
passive-mode packet sending, MAC key normalization)."""

from unittest import mock

import oida.protocols.discovery.cli_runner as m
from oida.protocols.discovery.cli_runner import DiscoveryScanner, discovery
from oida.protocols.discovery.model import DiscoveredDevice
from oida.utils.args_dict import ArgsDict


def _results_to_get_results(res):
    d = discovery.__new__(discovery)
    d.interface = "lo"
    d._scan_results = res
    d._scan_error = None
    return d.get_results()


def _discover(args, runner):
    s = DiscoveryScanner(ArgsDict({"timeout": 1, "interface": "lo", **args}))
    with (
        mock.patch.object(m, "check_raw_socket_capability", return_value=(True, "")),
        mock.patch.object(DiscoveryScanner, "_run_scanner", side_effect=runner),
        mock.patch.object(DiscoveryScanner, "_run_lldp_passive", return_value={}),
        mock.patch.object(DiscoveryScanner, "_run_dcp_active", return_value={}),
        mock.patch.object(DiscoveryScanner, "_correlate_ips_to_macs"),
        mock.patch.object(DiscoveryScanner, "_resolve_macs_from_arp_cache"),
        mock.patch.object(DiscoveryScanner, "_resolve_macs_via_arp"),
        mock.patch.object(DiscoveryScanner, "_resolve_ipv4_for_mac_only", return_value=0),
        mock.patch.object(DiscoveryScanner, "_run_ipv4_resolve_scanner", return_value=0),
        mock.patch.object(DiscoveryScanner, "_write_output_files"),
    ):
        return s.discover(connection=object())


def _boom(name):
    raise OSError("Operation not permitted")


class TestSuccessBookkeeping:
    def test_every_task_raises_is_failure(self):
        res = _discover({"active": True, "arp": True, "mdns": True}, _boom)
        out = _results_to_get_results(res)
        assert out["success"] is False
        assert out["error"]

    def test_no_tasks_enabled_is_failure(self):
        res = _discover({"no_passive": True}, lambda n: {})
        out = _results_to_get_results(res)
        assert out["success"] is False
        assert "no discovery methods" in out["error"].lower()

    def test_zero_devices_but_tasks_ran_is_success(self):
        res = _discover({}, lambda n: {})
        assert _results_to_get_results(res)["success"] is True

    def test_one_failing_task_among_successes_is_success(self):
        def runner(name):
            if name == "cdp":
                raise OSError("boom")
            return {}

        res = _discover({}, runner)
        out = _results_to_get_results(res)
        assert out["success"] is True
        assert "cdp" in res["task_errors"]

    def test_continuous_all_tasks_fail_is_failure(self):
        s = DiscoveryScanner(ArgsDict({"timeout": 1, "interface": "lo", "continuous": True}))

        def runner(name):
            s._stop_event.set()
            raise OSError("nope")

        results = {
            "devices": [],
            "protocols_used": [],
            "scan_mode": [],
            "statistics": {},
            "security_analysis": {},
        }
        with (
            mock.patch.object(DiscoveryScanner, "_run_scanner", side_effect=runner),
            mock.patch.object(DiscoveryScanner, "_run_lldp_passive", return_value={}),
            mock.patch.object(DiscoveryScanner, "_write_output_files"),
            mock.patch.object(DiscoveryScanner, "_correlate_ips_to_macs"),
            mock.patch.object(DiscoveryScanner, "_resolve_macs_from_arp_cache"),
        ):
            res = s._run_continuous(results)
        assert _results_to_get_results(res)["success"] is False


class TestPassiveDoesNotSend:
    def test_passive_only_sends_no_arp(self):
        s = DiscoveryScanner(ArgsDict({"interface": "lo", "timeout": 1}))
        assert s.active_mode is False

        def passive_task(name):
            return {
                "ip:10.0.0.9": DiscoveredDevice(ip_addresses=["10.0.0.9"], discovered_by=[name])
            }

        srp = mock.Mock(return_value=([], []))
        with (
            mock.patch.object(m, "check_raw_socket_capability", return_value=(True, "")),
            mock.patch.object(DiscoveryScanner, "_run_scanner", side_effect=passive_task),
            mock.patch.object(DiscoveryScanner, "_run_lldp_passive", return_value={}),
            mock.patch.object(DiscoveryScanner, "_resolve_macs_from_arp_cache"),
            mock.patch.object(DiscoveryScanner, "_resolve_ipv4_for_mac_only", return_value=0),
            mock.patch.object(DiscoveryScanner, "_write_output_files"),
            mock.patch.object(m, "scapy_srp", srp),
        ):
            s.discover(connection=object())
        assert srp.call_count == 0


class TestMacKeyNormalization:
    def _scanner(self):
        s = DiscoveryScanner(ArgsDict({"interface": "lo", "timeout": 1}))
        s.local_mac = None
        return s

    def test_dash_upper_mac_merges_with_colon_lower(self):
        s = self._scanner()
        s._merge_devices(
            {"a": DiscoveredDevice(mac_address="c0:56:e3:aa:bb:cc", ip_addresses=["10.0.0.5"])},
            "arp",
        )
        s._merge_devices({"b": DiscoveredDevice(mac_address="C0-56-E3-AA-BB-CC")}, "sadp")
        assert list(s.discovered_devices) == ["c0:56:e3:aa:bb:cc"]

    def test_live_merge_normalizes(self):
        s = self._scanner()
        s._merge_devices_live({"a": DiscoveredDevice(mac_address="C0-56-E3-AA-BB-CC")}, "sadp")
        s._merge_devices_live({"b": DiscoveredDevice(mac_address="c0:56:e3:aa:bb:cc")}, "arp")
        assert list(s.discovered_devices) == ["c0:56:e3:aa:bb:cc"]

    def test_local_mac_filter_matches_dash_form(self):
        s = self._scanner()
        s.local_mac = "c0:56:e3:aa:bb:cc"
        s._merge_devices({"a": DiscoveredDevice(mac_address="C0-56-E3-AA-BB-CC")}, "sadp")
        s._merge_devices_live({"a": DiscoveredDevice(mac_address="C0-56-E3-AA-BB-CC")}, "sadp")
        assert s.discovered_devices == {}
