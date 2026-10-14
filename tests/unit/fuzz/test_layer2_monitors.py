"""L2 probe monitors (ARP, PROFINET-DCP Identify) and monitor-target decoupling.

Only the kernel boundary is faked (``socket.socket``, ``if_nametoindex`` and the
interface ioctl helpers); the monitors' frame building, filtering and verdict
logic run as shipped.
"""

import socket
import struct
from typing import List
from unittest.mock import patch

import pytest

from oida.fuzz.core.base_fuzzer import BaseFuzzer
from oida.fuzz.core.config import FuzzerConfig, MonitorConfig, MonitorSpec
from oida.fuzz.monitors import layer2
from oida.fuzz.monitors.layer2 import (
    ARPProbeMonitor,
    MonitorSetupError,
    ProfinetDCPIdentifyMonitor,
)
from oida.fuzz.monitors.registry import create_monitor

SRC_MAC = bytes.fromhex("020000000001")
SRC_IP = bytes([192, 168, 1, 10])
DUT_MAC = bytes.fromhex("0016e8aabbcc")
DUT_IP = "192.168.1.50"
DUT_IP_BYTES = bytes([192, 168, 1, 50])

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_PACKET"), reason="AF_PACKET is Linux-only")


class FakePacketSocket:
    """Stands in for the AF_PACKET socket; replays queued (frame, addr) results."""

    instances: List["FakePacketSocket"] = []
    queue: List[object] = []

    def __init__(self, *args, **kwargs):
        self.sent: List[bytes] = []
        self.timeout = None
        self.closed = False
        FakePacketSocket.instances.append(self)

    def bind(self, addr):
        self.bound = addr

    def settimeout(self, t):
        self.timeout = t

    def send(self, data):
        self.sent.append(data)
        return len(data)

    def recvfrom(self, n):
        if not FakePacketSocket.queue:
            raise TimeoutError("timed out")
        item = FakePacketSocket.queue.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def kernel_boundary():
    FakePacketSocket.instances = []
    FakePacketSocket.queue = []
    with (
        patch.object(layer2.socket, "socket", FakePacketSocket),
        patch.object(layer2.socket, "if_nametoindex", return_value=2),
        patch.object(layer2, "get_interface_mac", return_value=SRC_MAC),
        patch.object(layer2, "get_interface_ip", return_value=SRC_IP),
    ):
        yield


def _arp_reply(sender_ip=DUT_IP_BYTES, opcode=2) -> bytes:
    eth = SRC_MAC + DUT_MAC + struct.pack(">H", 0x0806)
    arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, opcode) + DUT_MAC + sender_ip + SRC_MAC + SRC_IP
    return (eth + arp).ljust(60, b"\x00")


def _dcp_reply(frame_id=0xFEFF, src=DUT_MAC) -> bytes:
    eth = SRC_MAC + src + struct.pack(">H", 0x8892)
    return (eth + struct.pack(">HBB", frame_id, 5, 1) + b"\x00" * 10).ljust(60, b"\x00")


def _probe_sock() -> FakePacketSocket:
    return FakePacketSocket.instances[-1]


class TestARPProbeMonitor:
    def test_request_is_well_formed(self):
        mon = ARPProbeMonitor(host=DUT_IP, interface="eth0")
        req = mon._build_request()
        assert req[0:6] == b"\xff" * 6
        assert req[6:12] == SRC_MAC
        assert struct.unpack(">H", req[12:14])[0] == 0x0806
        assert struct.unpack(">H", req[20:22])[0] == 1  # who-has
        assert req[22:28] == SRC_MAC and req[28:32] == SRC_IP
        assert req[32:38] == b"\x00" * 6
        assert req[38:42] == DUT_IP_BYTES
        assert len(req) == 60

    def test_matching_reply_is_alive(self):
        mon = ARPProbeMonitor(host=DUT_IP, interface="eth0")
        FakePacketSocket.queue = [(_arp_reply(), ("eth0", 0x0806, 0))]
        assert mon._check_alive_once() is True
        assert mon._probe_evidence == "ok"
        sock = _probe_sock()
        assert sock.closed and sock.timeout is not None
        assert sock.sent[0] == mon._build_request()

    def test_own_outgoing_frame_and_wrong_replies_ignored(self):
        mon = ARPProbeMonitor(host=DUT_IP, interface="eth0")
        FakePacketSocket.queue = [
            (mon._build_request(), ("eth0", 0x0806, 4)),  # looped-back own frame
            (_arp_reply(opcode=1), ("eth0", 0x0806, 0)),  # request, not reply
            (_arp_reply(sender_ip=bytes([10, 0, 0, 1])), ("eth0", 0x0806, 0)),  # other host
        ]
        assert mon._check_alive_once() is False
        assert mon._probe_evidence == "timeout"

    def test_no_reply_is_down(self):
        mon = ARPProbeMonitor(host=DUT_IP, interface="eth0")
        assert mon._check_alive_once() is False
        assert mon._probe_evidence == "timeout"
        assert _probe_sock().closed

    def test_requires_ipv4_host(self):
        with pytest.raises(MonitorSetupError):
            ARPProbeMonitor(host="not-an-ip", interface="eth0")
        with pytest.raises(MonitorSetupError):
            ARPProbeMonitor(host="", interface="eth0")


class TestProfinetDCPIdentifyMonitor:
    def test_request_is_identify_all(self):
        mon = ProfinetDCPIdentifyMonitor(interface="eth0")
        req = mon._build_request()
        assert req[0:6] == bytes.fromhex("010ecf000000")
        assert req[6:12] == SRC_MAC
        assert struct.unpack(">H", req[12:14])[0] == 0x8892
        assert struct.unpack(">H", req[14:16])[0] == 0xFEFE
        assert req[16] == 5 and req[17] == 0  # Identify, Request
        assert struct.unpack(">H", req[24:26])[0] == 4  # DCPDataLength
        assert req[26:30] == b"\xff\xff\x00\x00"  # All-selector block

    def test_identify_response_is_alive(self):
        mon = ProfinetDCPIdentifyMonitor(interface="eth0")
        FakePacketSocket.queue = [(_dcp_reply(0xFEFF), ("eth0", 0x8892, 0))]
        assert mon._check_alive_once() is True
        assert mon._probe_evidence == "ok"
        assert _probe_sock().closed

    def test_set_frameid_is_not_a_reply(self):
        mon = ProfinetDCPIdentifyMonitor(interface="eth0")
        FakePacketSocket.queue = [(_dcp_reply(0xFEFD), ("eth0", 0x8892, 0))]
        assert mon._check_alive_once() is False
        assert mon._probe_evidence == "timeout"

    def test_no_reply_is_down(self):
        mon = ProfinetDCPIdentifyMonitor(interface="eth0")
        assert mon._check_alive_once() is False
        assert mon._probe_evidence == "timeout"

    def test_target_mac_filters_sender(self):
        mon = ProfinetDCPIdentifyMonitor(interface="eth0", target_mac="00:16:e8:aa:bb:cc")
        other = bytes.fromhex("0016e8000099")
        FakePacketSocket.queue = [(_dcp_reply(src=other), ("eth0", 0x8892, 0))]
        assert mon._check_alive_once() is False
        FakePacketSocket.queue = [(_dcp_reply(), ("eth0", 0x8892, 0))]
        assert mon._check_alive_once() is True


class TestSetupGuards:
    def test_no_af_packet_raises_instead_of_blind_monitor(self):
        class NoPacketSocketModule:
            """socket module look-alike without AF_PACKET (macOS / Windows)."""

            socket = FakePacketSocket

        with patch.object(layer2, "socket", NoPacketSocketModule):
            with pytest.raises(MonitorSetupError, match="AF_PACKET"):
                ProfinetDCPIdentifyMonitor(interface="eth0")

    def test_missing_interface_raises(self):
        with pytest.raises(MonitorSetupError, match="interface"):
            ProfinetDCPIdentifyMonitor(interface=None)
        with patch.object(layer2.socket, "if_nametoindex", side_effect=OSError("no such")):
            with pytest.raises(MonitorSetupError, match="not found"):
                ARPProbeMonitor(host=DUT_IP, interface="nope0")

    def test_permission_error_is_clear(self):
        def deny(*a, **k):
            raise PermissionError(1, "Operation not permitted")

        with patch.object(layer2.socket, "socket", deny):
            with pytest.raises(MonitorSetupError, match="CAP_NET_RAW"):
                ARPProbeMonitor(host=DUT_IP, interface="eth0")


class TestRegistry:
    def test_arp(self):
        mon = create_monitor("arp", host=DUT_IP, interface="eth0")
        assert isinstance(mon, ARPProbeMonitor)
        assert mon.host == DUT_IP and mon.interface == "eth0"

    def test_profinet_identify(self):
        mon = create_monitor(
            "profinet-identify", host="ignored", interface="eth0", target_mac="00:16:e8:aa:bb:cc"
        )
        assert isinstance(mon, ProfinetDCPIdentifyMonitor)
        assert mon.target_mac == DUT_MAC

    def test_setup_failure_yields_none_not_a_blind_monitor(self):
        with patch.object(layer2.socket, "if_nametoindex", side_effect=OSError("no such")):
            assert create_monitor("arp", host=DUT_IP, interface="nope0") is None


class _NoopFuzzer(BaseFuzzer):
    def _define_protocol(self) -> None:
        pass


def _fuzzer(**overrides) -> BaseFuzzer:
    params = dict(
        target_ip="aa:bb:cc:dd:ee:ff",
        target_port=0,
        protocol="stub",
        web_interface=False,
        log_session=False,
        console_output=False,
    )
    params.update(overrides)
    return _NoopFuzzer(FuzzerConfig(**params))


class TestMonitorDecoupling:
    def test_monitor_host_overrides_target_ip(self):
        fz = _fuzzer(monitor_host=DUT_IP, monitor_interface="eth0")
        cfg = MonitorConfig(monitors=[MonitorSpec("arp")])
        (mon,) = fz._create_monitors_from_config(cfg)
        assert mon.host == DUT_IP

    def test_falls_back_to_target_ip(self):
        fz = _fuzzer()
        cfg = MonitorConfig(monitors=[MonitorSpec("socket")])
        (mon,) = fz._create_monitors_from_config(cfg)
        assert mon.host == "aa:bb:cc:dd:ee:ff"

    @pytest.mark.parametrize(
        "kwargs,expected",
        [
            ({"monitor_interface": "enp3s0", "protocol_options": {"interface": "x"}}, "enp3s0"),
            ({"protocol_options": {"interface": "eth7"}}, "eth7"),
            ({}, "eth0"),
        ],
    )
    def test_interface_resolution_order(self, kwargs, expected):
        fz = _fuzzer(monitor_mac="00:16:e8:aa:bb:cc", **kwargs)
        cfg = MonitorConfig(monitors=[MonitorSpec("profinet-identify")])
        (mon,) = fz._create_monitors_from_config(cfg)
        assert mon.interface == expected
        assert mon.target_mac == DUT_MAC
