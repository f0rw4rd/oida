"""Crash-oracle regressions: wrong monitors, port 0, masking and false-crash probes.

Only the socket boundary is faked; the monitors under test are production code.
"""

from __future__ import annotations

import socket
import struct
from typing import Any, List

import pytest

from oida.fuzz.monitors import CombinedMonitor
from oida.fuzz.monitors.application import DNSQueryMonitor
from oida.fuzz.monitors.base import CrashTracker
from oida.fuzz.monitors.http2 import HTTP2Monitor
from oida.fuzz.monitors.industrial import BACnetMonitor
from oida.fuzz.monitors.infrastructure import DHCPDiscoverMonitor
from oida.fuzz.monitors.medical import HL7Monitor
from oida.fuzz.monitors.network import PingMonitor, SNMPHealthMonitor, SocketHealthMonitor
from oida.fuzz.monitors.opcua import OPCUAMonitor


class FakeSocket:
    """Scripted socket: each recv() pops one scripted item (bytes or exception)."""

    def __init__(self, recv_script: List[Any], connect_exc: BaseException | None = None):
        self.recv_script = list(recv_script)
        self.connect_exc = connect_exc
        self.sent: List[bytes] = []
        self.closed = False

    def settimeout(self, _t):
        pass

    def setsockopt(self, *_a):
        pass

    def bind(self, _addr):
        pass

    def connect(self, _addr):
        if self.connect_exc:
            raise self.connect_exc

    def send(self, data):
        self.sent.append(data)
        return len(data)

    sendall = send

    def recv(self, _n):
        if not self.recv_script:
            raise TimeoutError("timed out")
        item = self.recv_script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self):
        self.closed = True


def patch_socket(monkeypatch, fake: FakeSocket) -> FakeSocket:
    monkeypatch.setattr(socket, "socket", lambda *a, **kw: fake)
    return fake


def probe(monitor, monkeypatch, *, recv=(), connect_exc=None):
    """Run one probe against a fake socket; return (alive, evidence)."""
    patch_socket(monkeypatch, FakeSocket(list(recv), connect_exc))
    alive = monitor._check_alive_once(None)
    return alive, monitor._probe_evidence


# ---------------------------------------------------------------- SNMP


def snmp_reply(request_id: int = 1, pdu_tag: int = 0xA2) -> bytes:
    def tlv(tag, val):
        return bytes([tag, len(val)]) + val

    pdu = tlv(
        pdu_tag,
        tlv(0x02, bytes([request_id])) + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x30, b""),
    )
    return tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, b"public") + pdu)


def test_snmp_oracle(monkeypatch):
    mon = SNMPHealthMonitor("127.0.0.1")
    assert probe(mon, monkeypatch, connect_exc=ConnectionRefusedError()) == (False, "refused")
    assert probe(mon, monkeypatch) == (False, "timeout")
    assert probe(mon, monkeypatch, recv=[b"\x00\x01garbage"]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[snmp_reply(request_id=9)]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[snmp_reply(pdu_tag=0xA0)]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[ConnectionRefusedError()]) == (False, "refused")
    assert probe(mon, monkeypatch, recv=[snmp_reply()]) == (True, "ok")


# ---------------------------------------------------------------- BACnet

I_AM = bytes.fromhex("810b000c01001000c4020000")


def test_bacnet_oracle(monkeypatch):
    mon = BACnetMonitor("127.0.0.1")
    assert probe(mon, monkeypatch, connect_exc=ConnectionRefusedError())[1] == "refused"
    assert probe(mon, monkeypatch) == (False, "timeout")
    assert probe(mon, monkeypatch, recv=[b""]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[b"HTTP/1.0 400 Bad\r\n"]) == (False, "bad-reply")
    # BVLC type right but length field does not match the datagram.
    assert probe(mon, monkeypatch, recv=[I_AM[:-1]]) == (False, "bad-reply")
    # NPDU-carrying function without NPDU version 1.
    assert probe(mon, monkeypatch, recv=[bytes.fromhex("810b000c02001000c4020000")]) == (
        False,
        "bad-reply",
    )
    assert probe(mon, monkeypatch, recv=[I_AM]) == (True, "ok")
    # BVLC-Result (no APDU) from a live stack is still a valid answer.
    assert probe(mon, monkeypatch, recv=[bytes.fromhex("810000060000")]) == (True, "ok")


# ---------------------------------------------------------------- DNS

DNS_HDR = b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00"


def test_dns_oracle(monkeypatch):
    mon = DNSQueryMonitor("127.0.0.1")
    assert probe(mon, monkeypatch, connect_exc=ConnectionRefusedError())[1] == "refused"
    assert probe(mon, monkeypatch) == (False, "timeout")
    assert probe(mon, monkeypatch, recv=[b"junk"]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[b"\xaa\xaa\x81\x80" + b"\x00" * 8]) == (
        False,
        "bad-reply",
    )  # wrong txid
    assert probe(mon, monkeypatch, recv=[b"\x12\x34\x01\x00" + b"\x00" * 8]) == (
        False,
        "bad-reply",
    )  # QR clear: that is our own query echoed, not a response
    assert probe(mon, monkeypatch, recv=[DNS_HDR]) == (True, "ok")
    # SERVFAIL (RCODE 2) still proves the resolver answered.
    servfail = bytearray(DNS_HDR)
    servfail[3] = 0x82
    assert probe(mon, monkeypatch, recv=[bytes(servfail)]) == (True, "ok")


# ---------------------------------------------------------------- DHCP


def dhcp_reply(msg_type: int = 2, xid: int = 0x12345678, cookie: bytes = b"\x63\x82\x53\x63"):
    head = bytes([2, 1, 6, 0]) + struct.pack(">I", xid) + b"\x00" * 228
    return head + cookie + bytes([53, 1, msg_type, 255])


def test_dhcp_discover_clears_broadcast_flag(monkeypatch):
    mon = DHCPDiscoverMonitor("127.0.0.1")
    discover = mon._create_dhcp_discover()
    assert struct.unpack(">H", discover[10:12])[0] & 0x8000 == 0


def test_dhcp_oracle(monkeypatch):
    mon = DHCPDiscoverMonitor("127.0.0.1")
    assert probe(mon, monkeypatch, connect_exc=ConnectionRefusedError())[1] == "refused"
    assert probe(mon, monkeypatch) == (False, "timeout")
    assert probe(mon, monkeypatch, recv=[b"\x02" + b"\x00" * 300]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[dhcp_reply(xid=1)]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[dhcp_reply(cookie=b"\x00" * 4)]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[dhcp_reply(msg_type=5)]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[dhcp_reply()]) == (True, "ok")


# ---------------------------------------------------------------- HL7

HL7_AA = b"\x0bMSH|^~\\&|A|B|C|D|20260101||ACK|1|P|2.5\rMSA|AA|1|\r\x1c\x0d"
HL7_AE = HL7_AA.replace(b"MSA|AA", b"MSA|AE")


def test_hl7_baseline_requires_wellformed_ack(monkeypatch):
    mon = HL7Monitor("127.0.0.1")
    assert probe(mon, monkeypatch, connect_exc=ConnectionRefusedError())[1] == "refused"
    assert probe(mon, monkeypatch, recv=[b""]) == (False, "timeout")
    assert probe(mon, monkeypatch, recv=[b"\x0bjunk\x1c\x0d", b""]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[b"\x0bMSH|no end marker, no MSA", b""]) == (
        False,
        "bad-reply",
    )
    assert mon.baseline_established is False
    assert probe(mon, monkeypatch, recv=[HL7_AA, b""]) == (True, "ok")
    assert mon.baseline_ack_code == "AA"


def test_hl7_ack_code_drift_is_alive(monkeypatch):
    mon = HL7Monitor("127.0.0.1")
    assert probe(mon, monkeypatch, recv=[HL7_AA, b""])[0] is True
    assert probe(mon, monkeypatch, recv=[HL7_AE, b""]) == (True, "ok")


# ---------------------------------------------------------------- OPC UA

OPCUA_ACK = b"ACKF" + struct.pack("<I", 28) + struct.pack("<IIIII", 0, 65535, 65535, 0, 0)
OPCUA_ERR = b"ERRF" + struct.pack("<III", 16, 0x80830000, 0xFFFFFFFF)


def test_opcua_oracle(monkeypatch):
    mon = OPCUAMonitor("127.0.0.1")
    assert probe(mon, monkeypatch, connect_exc=ConnectionRefusedError())[1] == "refused"
    assert probe(mon, monkeypatch) == (False, "timeout")
    assert probe(mon, monkeypatch, recv=[b"GET / HTTP/1.1\r\n\r\n"]) == (False, "bad-reply")
    assert probe(mon, monkeypatch, recv=[OPCUA_ACK]) == (True, "ok")


def test_opcua_err_reply_is_alive(monkeypatch):
    mon = OPCUAMonitor("127.0.0.1")
    assert probe(mon, monkeypatch, recv=[OPCUA_ERR]) == (True, "ok")
    assert mon.baseline_established is False  # ERR must not become the baseline


# ---------------------------------------------------------------- HTTP/2


def test_http2_failed_connect_clears_socket(monkeypatch):
    mon = HTTP2Monitor("127.0.0.1", 9080, timeout=0.2)
    fake = FakeSocket([], connect_exc=ConnectionRefusedError())
    monkeypatch.setattr(mon, "_create_socket", lambda: fake)

    assert mon._check_alive_once(None) is False
    assert mon._sock is None  # next probe must reconnect, not reuse a dead socket
    assert fake.closed is True
    assert mon._probe_evidence == "refused"

    # Target recovers: the next probe must open a fresh connection and succeed.
    import h2.config
    import h2.connection

    server = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
    server.initiate_connection()
    good = FakeSocket([server.data_to_send()])
    monkeypatch.setattr(mon, "_create_socket", lambda: good)
    assert mon._connect() is True
    assert mon._sock is good


# ---------------------------------------------------------------- CrashTracker


def test_shared_tracker_counts_one_outage_once():
    tracker = CrashTracker("t")
    tracker.record_crash(1, monitor_name="A", reason="down")
    tracker.record_crash(1, monitor_name="B", reason="down")
    assert tracker.crash_count == 1
    assert set(tracker.get_crash_summary()["monitors_with_crashes"]) == {"A", "B"}

    # Restart is claimed once per episode, and a sibling can claim again after
    # the first reporter recovers while the other is still down.
    assert tracker.claim_restart() is True
    assert tracker.claim_restart() is False
    tracker.record_recovery(2, monitor_name="A")
    assert tracker.is_crashed is True
    assert tracker.claim_restart() is True
    tracker.record_recovery(3, monitor_name="B")
    assert tracker.is_crashed is False
    assert tracker.get_crash_summary()["unrecovered_count"] == 0

    # A genuinely new outage counts again.
    tracker.record_crash(9, monitor_name="A")
    assert tracker.crash_count == 2


def test_combined_monitor_two_children_one_outage():
    ping, sock = PingMonitor("127.0.0.1"), SocketHealthMonitor("127.0.0.1", 9)
    combined = CombinedMonitor("127.0.0.1", 9, monitors=[ping, sock])
    ping._on_crash_detected()
    sock._on_crash_detected()
    assert combined.crash_count == 1
    assert ping.crash_tracker is sock.crash_tracker is combined.crash_tracker


# ---------------------------------------------------------------- default ports

# Raw / L2 / generic fuzzers have no TCP/UDP port by design.
PORTLESS = {
    "ethercat",
    "goose",
    "icmp",
    "icmpv6",
    "igmp",
    "ipv4",
    "modbus_rtu",
    "mutation",
    "pppoe",
    "profinet",
    "tcp",
}


def test_every_port_based_fuzzer_resolves_a_default_port():
    from oida.fuzz.protocols import PROTOCOL_FUZZERS
    from oida.fuzz_cli import resolve_default_port

    zero = sorted(
        name
        for name, cls in PROTOCOL_FUZZERS.items()
        if name not in PORTLESS and not resolve_default_port(cls, name)
    )
    assert zero == [], f"fuzzers that would probe port 0 without -p: {zero}"


@pytest.mark.parametrize(
    "name,port",
    [
        ("hart", 5094),
        ("knx", 3671),
        ("netbios", 137),
        ("6lowpan", 17754),
        ("dhcpv6", 547),
        ("can", 29536),
        ("daytime", 13),
        ("echo", 7),
        ("astm", 12000),
    ],
)
def test_default_port_values(name, port):
    from oida.fuzz.protocols import PROTOCOL_FUZZERS
    from oida.fuzz_cli import resolve_default_port

    assert resolve_default_port(PROTOCOL_FUZZERS[name], name) == port


def test_resolver_honors_uppercase_class_attribute():
    from oida.fuzz_cli import resolve_default_port

    class F:
        DEFAULT_PORT = 4242

    assert resolve_default_port(F, "nope") == 4242


# ---------------------------------------------------------------- monitor assignment


def test_dhcpv6_and_astm_get_no_wrong_monitor():
    from oida.fuzz.protocols import PROTOCOL_FUZZERS

    dhcpv6 = PROTOCOL_FUZZERS["dhcpv6"]
    # Must not use the registry "dhcp" (DHCPv4) monitor; the v6 liveness probe
    # comes from DHCPv6's own setup_custom_monitors(), not the DHCPv4 override.
    assert "dhcp" not in dhcpv6.DEFAULT_MONITORS
    assert "setup_custom_monitors" in vars(dhcpv6)
    assert dhcpv6.setup_custom_monitors is not PROTOCOL_FUZZERS["dhcp"].setup_custom_monitors
    # astm uses the socket monitor ("socket" or "socket:<interval>"), never a
    # wrong protocol monitor.
    astm_mon = PROTOCOL_FUZZERS["astm"].DEFAULT_MONITORS
    assert astm_mon.split(":")[0] == "socket", astm_mon
