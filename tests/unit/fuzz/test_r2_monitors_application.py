"""Round-2 regression tests for fuzz/monitors/application.py."""

import struct

from oida.fuzz.monitors.application import DNSQueryMonitor


def _qtype(query: bytes) -> int:
    i = 12
    while query[i]:
        i += query[i] + 1
    return struct.unpack(">H", query[i + 1 : i + 3])[0]


def test_dnssd_enumeration_name_queries_ptr():
    m = DNSQueryMonitor(host="127.0.0.1", port=5353, query_domain="_services._dns-sd._udp.local")
    assert _qtype(m._create_dns_query()) == 12


def test_plain_name_still_queries_a():
    m = DNSQueryMonitor(host="127.0.0.1")
    assert _qtype(m._create_dns_query()) == 1


def test_explicit_qtype_wins():
    m = DNSQueryMonitor(host="127.0.0.1", query_domain="x.local", qtype=28)
    assert _qtype(m._create_dns_query()) == 28
