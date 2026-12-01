"""Regression tests for discovery module review findings (netbios, llmnr, mdns, enrich)."""

import struct
import threading
import time

import pytest

from tests.service_gate import require_import

require_import("scapy.all")

from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, Ether  # noqa: E402
from scapy.layers.netbios import (  # noqa: E402
    NBNSHeader,
    NBNSNodeStatusResponse,
    NBNSNodeStatusResponseService,
)

from oida.protocols.discovery.active import enrich  # noqa: E402
from oida.protocols.discovery.active.llmnr import LLMNRScanner  # noqa: E402
from oida.protocols.discovery.active.netbios import NetBIOSScanner  # noqa: E402
from oida.protocols.discovery.model import DiscoveredDevice  # noqa: E402
from oida.protocols.discovery.passive.mdns import MDNSPassiveListener  # noqa: E402
from oida.protocols.discovery.passive.netbios import NetBIOSPassiveListener  # noqa: E402


def real_nbstat_response(names, mac, *, pointer=False):
    """RFC 1002 4.2.18 response: QDCOUNT=0, answer RR with encoded name."""
    enc = b"CK" + b"A" * 30  # "*" first-level encoded
    hdr = struct.pack(">HHHHHH", 0x1234, 0x8400, 0, 1, 0, 0)
    body = bytes([len(names)])
    for n, sfx, fl in names:
        body += n.ljust(15).encode() + bytes([sfx]) + struct.pack(">H", fl)
    body += bytes(mac) + b"\x00" * 40
    name = b"\xc0\x0c" if pointer else b"\x20" + enc + b"\x00"
    ans = name + struct.pack(">HHIH", 0x21, 1, 0, len(body))
    return hdr + ans + body


def _active():
    return NetBIOSScanner.__new__(NetBIOSScanner)


class TestActiveNbstat:
    NAMES = [("TESTPC", 0x00, 0x0400), ("WORKGROUP", 0x00, 0x8400)]
    MAC = (0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF)

    def test_real_nbstat_response_parses(self):
        data = real_nbstat_response(self.NAMES, self.MAC)
        dev = _active()._parse_nbstat_response(data, "10.0.0.5")
        assert dev is not None
        assert dev.name == "TESTPC"
        assert dev.netbios_data["workgroup"] == "WORKGROUP"
        assert dev.mac_address == "aa:bb:cc:dd:ee:ff"

    def test_compression_pointer_answer_name(self):
        data = real_nbstat_response(self.NAMES, self.MAC, pointer=True)
        dev = _active()._parse_nbstat_response(data, "10.0.0.5")
        assert dev is not None and dev.name == "TESTPC"

    def test_truncated_responses_return_none(self):
        data = real_nbstat_response(self.NAMES, self.MAC)
        for cut in range(0, 60, 3):
            try:
                _active()._parse_nbstat_response(data[:cut], "10.0.0.5")
            except Exception as e:  # pragma: no cover
                pytest.fail(f"raised at cut={cut}: {e}")
        assert _active()._parse_nbstat_response(data[:20], "10.0.0.5") is None

    def test_zero_unit_id_not_stored_as_mac(self):
        z = real_nbstat_response([("HOSTA", 0, 0x0400)], (0,) * 6)
        dev = _active()._parse_nbstat_response(z, "10.0.0.1")
        assert dev is not None and not dev.mac_address

    def test_two_samba_hosts_with_zero_unit_id_stay_distinct(self):
        from oida.protocols.discovery import DiscoveryScanner

        s = _active()
        d1 = s._parse_nbstat_response(
            real_nbstat_response([("HOSTA", 0, 0x0400)], (0,) * 6), "10.0.0.1"
        )
        d2 = s._parse_nbstat_response(
            real_nbstat_response([("HOSTB", 0, 0x0400)], (0,) * 6), "10.0.0.2"
        )
        sc = DiscoveryScanner({"target": "eth0"})
        sc._merge_devices({"10.0.0.1": d1}, "netbios")
        sc._merge_devices({"10.0.0.2": d2}, "netbios")
        assert len(sc.discovered_devices) == 2, list(sc.discovered_devices)


def _passive_nb():
    lst = NetBIOSPassiveListener.__new__(NetBIOSPassiveListener)
    lst.interface = "eth0"
    lst.timeout = 1
    lst.discovered_devices = {}
    lst.workgroups = {}
    lst._lock = threading.Lock()
    return lst


def _node_status_pkt(eth_src, unit_mac):
    svc = NBNSNodeStatusResponseService
    pkt = (
        Ether(src=eth_src)
        / IP(src="10.0.0.2", dst="10.0.0.9")
        / UDP(sport=137, dport=137)
        / NBNSHeader(RESPONSE=1, OPCODE=0, ANCOUNT=1)
        / NBNSNodeStatusResponse(
            NODE_NAME=[
                svc(NETBIOS_NAME="WORKGROUP      ", SUFFIX=0x00, NAME_FLAGS=0x84),
                svc(NETBIOS_NAME="HOSTB          ", SUFFIX=0x00, NAME_FLAGS=0x04),
            ],
            MAC_ADDRESS=unit_mac,
        )
    )
    return Ether(bytes(pkt))


class TestPassiveNetbios:
    def test_group_flag_assigns_workgroup_and_computer_name(self):
        lst = _passive_nb()
        lst.feed_packet(_node_status_pkt("aa:bb:cc:00:00:02", "aa:bb:cc:00:00:02"))
        nb = lst.discovered_devices["aa:bb:cc:00:00:02"].netbios_data
        assert nb["workgroup"] == "WORKGROUP", nb
        assert nb["computer_name"] == "HOSTB", nb

    def test_zero_unit_id_falls_back_to_ethernet_source(self):
        lst = _passive_nb()
        lst.feed_packet(_node_status_pkt("aa:bb:cc:00:00:07", "00:00:00:00:00:00"))
        assert "00:00:00:00:00:00" not in lst.discovered_devices
        dev = lst.discovered_devices["aa:bb:cc:00:00:07"]
        assert dev.mac_address == "aa:bb:cc:00:00:07"


def _llmnr():
    s = LLMNRScanner.__new__(LLMNRScanner)
    s.discovered_devices = {}
    s._lock = threading.Lock()
    return s


def test_llmnr_query_does_not_name_the_sender_after_the_target():
    s = _llmnr()
    query = bytes(DNS(id=7, qr=0, rd=0, qd=DNSQR(qname="fileserver", qtype="A")))
    s._parse_llmnr_response(query, "10.0.0.9")
    assert "10.0.0.9" not in s.discovered_devices


def test_llmnr_response_still_registers_hostname():
    s = _llmnr()
    resp = bytes(
        DNS(
            id=7,
            qr=1,
            qd=DNSQR(qname="fileserver", qtype="A"),
            an=DNSRR(rrname="fileserver", type="A", rdata="10.0.0.8"),
        )
    )
    s._parse_llmnr_response(resp, "10.0.0.8")
    assert s.discovered_devices["10.0.0.8"].name == "fileserver"


MAC = "de:ad:be:ef:00:01"


def _mdns():
    lst = MDNSPassiveListener.__new__(MDNSPassiveListener)
    lst.interface = "eth0"
    lst.timeout = 30
    lst.discovered_devices = {}
    lst.services = {}
    lst._lock = threading.Lock()
    return lst


def _mdns_query(lst, ip):
    q = (
        Ether(src=MAC)
        / IP(src=ip)
        / UDP(sport=5353, dport=5353)
        / DNS(qr=0, qdcount=1, ancount=0, qd=DNSQR(qname="_ipp._tcp.local", qtype="PTR"))
    )
    lst.feed_packet(q)


def _mdns_answer(lst, ip, rr):
    dns = DNS(qr=1, aa=1, ancount=1, an=rr)
    lst.feed_packet(Ether(src=MAC) / IP(src=ip) / UDP(sport=5353, dport=5353) / dns)


class TestMdnsQuerierFirst:
    def test_a_record_fills_name_address_and_hostname(self):
        lst = _mdns()
        _mdns_query(lst, "192.168.1.55")
        rr = DNSRR(rrname="printer.local.", type="A", rdata="192.168.1.55")
        _mdns_answer(lst, "192.168.1.55", rr)
        dev = lst.discovered_devices[MAC]
        assert dev.name == "printer.local", repr(dev.name)
        assert dev.mdns_data.get("hostname") == "printer.local"
        assert "192.168.1.55" in dev.ip_addresses

    def test_aaaa_record_fills_name_and_adds_address(self):
        lst = _mdns()
        _mdns_query(lst, "192.168.1.55")
        rr = DNSRR(rrname="printer.local.", type="AAAA", rdata="fe80::1")
        _mdns_answer(lst, "192.168.1.55", rr)
        dev = lst.discovered_devices[MAC]
        assert dev.name == "printer.local"
        assert "fe80::1" in dev.ip_addresses
        assert dev.mdns_data.get("hostname") == "printer.local"

    def test_existing_name_not_overwritten(self):
        lst = _mdns()
        _mdns_query(lst, "192.168.1.55")
        lst.discovered_devices[MAC].name = "KnownName"
        rr = DNSRR(rrname="printer.local.", type="A", rdata="192.168.1.55")
        _mdns_answer(lst, "192.168.1.55", rr)
        assert lst.discovered_devices[MAC].name == "KnownName"


def _devices(n):
    return {
        f"ip:10.0.{i // 250}.{i % 250 + 1}": DiscoveredDevice(
            ip_addresses=[f"10.0.{i // 250}.{i % 250 + 1}"]
        )
        for i in range(n)
    }


class TestEnrichCollectTimeout:
    def test_ping_keeps_partial_results_on_collect_timeout(self, monkeypatch):
        monkeypatch.setattr(enrich.PingEnrichScanner, "COLLECT_GRACE_S", 0)
        s = enrich.PingEnrichScanner("eth0", timeout=0, devices=_devices(120))

        def fake_ping(ip):
            if ip.endswith(".1"):
                return 1.0
            time.sleep(0.4)
            return None

        s._ping_host = fake_ping
        result = s.scan()
        assert "ip:10.0.0.1" in result, "alive host dropped on collection timeout"

    def test_reverse_dns_keeps_partial_results_on_collect_timeout(self, monkeypatch):
        monkeypatch.setattr(enrich.ReverseDNSEnrichScanner, "COLLECT_GRACE_S", 0)
        s = enrich.ReverseDNSEnrichScanner("eth0", timeout=0, devices=_devices(120))

        def fake_lookup(ip):
            if ip.endswith(".1"):
                return "host1.example"
            time.sleep(0.4)
            return None

        s._reverse_lookup = fake_lookup
        result = s.scan()
        assert "ip:10.0.0.1" in result
        assert result["ip:10.0.0.1"].name == "host1"
