"""L2 (AF_PACKET) transport selection for raw-Ethernet fuzzers (GOOSE, PN-DCP).

Regression: both fuzzers build a complete Ethernet frame but used
ProtocolType.RAW, which routes to an IPPROTO_RAW/IP_HDRINCL socket and
sendto((host, 0)), failing with EINVAL on every send. Only the kernel socket
boundary (socket.socket) is mocked; production code runs as shipped.
"""

import socket
from unittest.mock import MagicMock

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.core.connections.raw_socket import RawSocketConnection
from oida.fuzz.core.connections.tcp import RealConnectionFactory
from oida.fuzz.protocols.ethercat import EtherCATFuzzer
from oida.fuzz.protocols.goose import GOOSEFuzzer
from oida.fuzz.protocols.ipv4 import IPv4Fuzzer
from oida.fuzz.protocols.pppoe import PPPoEFuzzer
from oida.fuzz.protocols.profinet import ProfinetDCPFuzzer

pytestmark = pytest.mark.core

FRAME = bytes.fromhex("010ccd010001001122334455") + bytes.fromhex("88b8") + b"\x00" * 24


@pytest.fixture
def fake_sock(monkeypatch):
    """Replace the kernel socket constructor; keep AF_PACKET available."""
    monkeypatch.setattr(socket, "AF_PACKET", 17, raising=False)
    sock = MagicMock()
    factory = MagicMock(return_value=sock)
    monkeypatch.setattr(socket, "socket", factory)
    return factory, sock


def test_l2_opens_af_packet_and_binds_interface(fake_sock):
    factory, sock = fake_sock
    conn = RawSocketConnection("00:00:00:00:00:00", 0, interface="eth7", protocol="l2")
    conn.open()
    factory.assert_called_once_with(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    sock.bind.assert_called_once_with(("eth7", 0))
    assert conn.info.startswith("raw-l2://")


def test_l2_send_passes_frame_through_unchanged(fake_sock):
    _, sock = fake_sock
    sock.send.return_value = len(FRAME)
    conn = RawSocketConnection("h", 0, interface="eth0", protocol="l2")
    conn.open()
    assert conn.send(FRAME) == len(FRAME)
    sock.send.assert_called_once_with(FRAME)


def test_l2_frame_never_uses_ip_sendto_path(fake_sock):
    """Original failure shape: Ethernet frame handed to sendto((host, 0))."""
    _, sock = fake_sock
    conn = RawSocketConnection("192.168.1.10", 0, interface="eth0", protocol="l2")
    conn.open()
    conn.send(FRAME)
    sock.sendto.assert_not_called()
    sock.setsockopt.assert_not_called()  # no IP_HDRINCL on an L2 socket


def test_ip_raw_mode_still_uses_sendto(fake_sock):
    _, sock = fake_sock
    conn = RawSocketConnection("192.168.1.10", 0, protocol="raw")
    conn.open()
    conn.send(b"\x45" + b"\x00" * 19)
    sock.sendto.assert_called_once()


def test_l2_recv_timeout_returns_empty(fake_sock):
    _, sock = fake_sock
    sock.recvfrom.side_effect = TimeoutError()
    conn = RawSocketConnection("h", 0, interface="eth0", protocol="l2")
    conn.open()
    assert conn.recv() == b""


def test_l2_requires_interface(fake_sock):
    conn = RawSocketConnection("h", 0, protocol="l2")
    with pytest.raises(Exception, match="interface"):
        conn.open()


def test_l2_without_af_packet_raises_clean_error(monkeypatch):
    monkeypatch.delattr(socket, "AF_PACKET", raising=False)
    factory = MagicMock()
    monkeypatch.setattr(socket, "socket", factory)
    conn = RawSocketConnection("h", 0, interface="eth0", protocol="l2")
    with pytest.raises(Exception, match="requires Linux"):
        conn.open()
    factory.assert_not_called()


def test_l2_permission_error_reports_root_required(fake_sock):
    factory, _ = fake_sock
    factory.side_effect = PermissionError(1, "Operation not permitted")
    conn = RawSocketConnection("h", 0, interface="eth0", protocol="l2")
    with pytest.raises(Exception, match="root"):
        conn.open()


def test_l2_send_oserror_maps_to_boofuzz_aborted(fake_sock):
    """A kernel-rejected fuzzed frame must be a recordable BoofuzzTargetConnection*
    failure, not a raw OSError/ConnectionError that escapes boofuzz's session
    catch (sessions/session.py) and aborts the whole campaign."""
    from boofuzz import exception as bz

    _, sock = fake_sock
    sock.send.side_effect = OSError(22, "Invalid argument")
    conn = RawSocketConnection("h", 0, interface="eth0", protocol="l2")
    conn.open()
    with pytest.raises(bz.BoofuzzTargetConnectionAborted) as exc:
        conn.send(FRAME)
    assert exc.value.socket_errno == 22


def test_send_on_closed_socket_maps_to_boofuzz_aborted():
    from boofuzz import exception as bz

    conn = RawSocketConnection("h", 0, interface="eth0", protocol="l2")
    with pytest.raises(bz.BoofuzzTargetConnectionAborted):
        conn.send(FRAME)


def test_factory_routes_raw_l2_to_l2_transport():
    config = FuzzerConfig(target_ip="00:00:00:00:00:00", target_port=0)
    config.protocol_type = ProtocolType.RAW_L2
    config.protocol_options = {"interface": "eth9"}
    conn = RealConnectionFactory().create_connection(config)
    assert isinstance(conn, RawSocketConnection)
    assert conn.protocol == "l2"
    assert conn.interface == "eth9"


def _cfg():
    config = FuzzerConfig(target_ip="127.0.0.1", target_port=0, protocol_type=ProtocolType.RAW)
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options = {
        "dst_mac": "01:0c:cd:01:00:01",
        "src_mac": "aa:bb:cc:dd:ee:ff",
    }
    return config


def test_goose_uses_l2_transport_and_no_default_monitor():
    fuzzer = GOOSEFuzzer(config=_cfg(), connection_factory=MockConnectionFactory())
    assert fuzzer.config.protocol_type == ProtocolType.RAW_L2
    assert GOOSEFuzzer.get_default_monitors() == "none"


def test_profinet_uses_l2_transport():
    fuzzer = ProfinetDCPFuzzer(config=_cfg(), connection_factory=MockConnectionFactory())
    assert fuzzer.config.protocol_type == ProtocolType.RAW_L2


def test_ethercat_uses_l2_transport_and_no_default_monitor():
    fuzzer = EtherCATFuzzer(config=_cfg(), connection_factory=MockConnectionFactory())
    assert fuzzer.config.protocol_type == ProtocolType.RAW_L2
    assert EtherCATFuzzer.get_default_monitors() == "none"


def test_pppoe_uses_l2_transport_and_no_default_monitor():
    fuzzer = PPPoEFuzzer(config=_cfg(), connection_factory=MockConnectionFactory())
    assert fuzzer.config.protocol_type == ProtocolType.RAW_L2
    assert PPPoEFuzzer.get_default_monitors() == "none"


@pytest.mark.parametrize(
    ("include_ethernet", "expected"),
    [(True, ProtocolType.RAW_L2), (False, ProtocolType.RAW)],
)
def test_ipv4_transport_follows_include_ethernet(include_ethernet, expected):
    config = _cfg()
    config.protocol_options["include_ethernet"] = include_ethernet
    fuzzer = IPv4Fuzzer(config=config, connection_factory=MockConnectionFactory())
    assert fuzzer.config.protocol_type == expected
    assert IPv4Fuzzer.get_default_monitors() == "none"
