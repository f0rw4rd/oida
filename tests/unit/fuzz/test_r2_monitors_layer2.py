"""Round-2 regression tests for oida.fuzz.monitors.layer2."""

import pytest

from oida.fuzz.monitors import layer2
from oida.fuzz.monitors.layer2 import MonitorSetupError, mac_to_bytes


@pytest.mark.parametrize("bad", ["00:16:e8", "00:16:e8:aa:bb", "00:16:e8:aa:bb:cc:dd", "00:16:e"])
def test_mac_to_bytes_rejects_wrong_length(bad):
    with pytest.raises(MonitorSetupError):
        mac_to_bytes(bad)


def test_mac_to_bytes_rejects_non_hex():
    with pytest.raises(MonitorSetupError):
        mac_to_bytes("zz:16:e8:aa:bb:cc")


def test_mac_to_bytes_valid():
    assert mac_to_bytes("00-16-E8:aa:bb:cc") == bytes.fromhex("0016e8aabbcc")


def test_profinet_monitor_rejects_short_target_mac():
    with pytest.raises(MonitorSetupError):
        layer2.ProfinetDCPIdentifyMonitor(interface="lo", target_mac="00:16:e8")
