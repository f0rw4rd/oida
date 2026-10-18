"""Raw-L2 fuzzers (GOOSE/EtherCAT/PROFINET) must fall back to an L2 liveness
probe instead of running with no crash oracle, and must degrade to *no* oracle
(never a fake one) when the probe cannot be set up.

The monitor classes need root/CAP_NET_RAW at construction, so the real ones are
stubbed here; this exercises the fuzzers' fallback *logic*, not the probes.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from oida.fuzz.monitors import layer2
from oida.fuzz.protocols.ethercat import EtherCATFuzzer
from oida.fuzz.protocols.goose import GOOSEFuzzer
from oida.fuzz.protocols.profinet import ProfinetDCPFuzzer

pytestmark = pytest.mark.core


def _fuzzer(cls, **cfg):
    f = cls.__new__(cls)
    f.interface = "eth0"
    f.target_mac = None
    f.log = MagicMock()
    f.config = SimpleNamespace(
        monitor_host=cfg.get("monitor_host"),
        monitor_interface=cfg.get("monitor_interface"),
        monitor_mac=cfg.get("monitor_mac"),
    )
    return f


@pytest.mark.parametrize("cls", [GOOSEFuzzer, EtherCATFuzzer])
def test_arp_fuzzers_build_probe_when_management_ip_given(cls):
    with patch.object(layer2, "ARPProbeMonitor") as arp:
        mons = _fuzzer(cls, monitor_host="10.0.0.5")._get_monitors()
    arp.assert_called_once_with(host="10.0.0.5", interface="eth0")
    assert mons == [arp.return_value]


@pytest.mark.parametrize("cls", [GOOSEFuzzer, EtherCATFuzzer])
def test_arp_fuzzers_run_without_oracle_when_no_ip(cls):
    f = _fuzzer(cls)  # no monitor_host
    assert f._get_monitors() == []
    f.log.warning.assert_called_once()


@pytest.mark.parametrize("cls", [GOOSEFuzzer, EtherCATFuzzer])
def test_arp_fuzzers_degrade_when_probe_setup_fails(cls):
    f = _fuzzer(cls, monitor_host="10.0.0.5")
    with patch.object(
        layer2, "ARPProbeMonitor", side_effect=layer2.MonitorSetupError("no CAP_NET_RAW")
    ):
        assert f._get_monitors() == []  # never a fake oracle
    f.log.warning.assert_called_once()


def test_profinet_prefers_dcp_identify_no_ip_needed():
    f = _fuzzer(ProfinetDCPFuzzer)  # no monitor_host at all
    with patch.object(layer2, "ProfinetDCPIdentifyMonitor") as dcp:
        mons = f._get_monitors()
    dcp.assert_called_once_with(interface="eth0", target_mac=None)
    assert mons == [dcp.return_value]


def test_profinet_falls_back_to_arp_when_dcp_unavailable():
    f = _fuzzer(ProfinetDCPFuzzer, monitor_host="10.0.0.9")
    with (
        patch.object(
            layer2, "ProfinetDCPIdentifyMonitor", side_effect=layer2.MonitorSetupError("no NIC")
        ),
        patch.object(layer2, "ARPProbeMonitor") as arp,
    ):
        mons = f._get_monitors()
    arp.assert_called_once_with(host="10.0.0.9", interface="eth0")
    assert mons == [arp.return_value]


def test_profinet_runs_without_oracle_when_neither_available():
    f = _fuzzer(ProfinetDCPFuzzer)  # no IP, DCP fails
    with patch.object(
        layer2, "ProfinetDCPIdentifyMonitor", side_effect=layer2.MonitorSetupError("no NIC")
    ):
        assert f._get_monitors() == []
    f.log.warning.assert_called_once()
