"""Regression tests for DHCP/DHCPv6 fuzzer review findings."""

import socket
import threading
import time

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.dhcp import DHCPFuzzer, DHCPv6Fuzzer


def _config(port=9999, ip="127.0.0.1"):
    c = FuzzerConfig(
        target_ip=ip, target_port=port, protocol_type=ProtocolType.UDP, enumerate=False
    )
    c.log_session = False
    c.console_output = False
    c.skip_pre_send_checks = True
    c.web_interface = False
    return c


def _node(fuzzer, name):
    for n in fuzzer.session.nodes.values():
        if n.name == name:
            return n
    raise AssertionError(name)


def _v4(enabled=None):
    c = _config()
    c.enabled_requests = enabled
    return DHCPFuzzer(config=c, connection_factory=MockConnectionFactory())


def _v6():
    return DHCPv6Fuzzer(config=_config(547), connection_factory=MockConnectionFactory())


def _walk_v4_options(data):
    opts = data[240:]
    out, i = [], 0
    while i < len(opts) and opts[i] != 255:
        if opts[i] == 0:
            i += 1
            continue
        ln = opts[i + 1]
        out.append((opts[i], ln, i + 2 + ln <= len(opts)))
        i += 2 + ln
    return out


def _group_cases(node, group_name):
    """Yield rendered bytes for every value of a boofuzz Group."""
    g = None
    for prim in _iter_prims(node):
        if prim.name == group_name:
            g = prim
    allv = [g.original_value()] + list(g.values[:])
    base = g._default_value
    outs = []
    for v in allv:
        g._default_value = v
        g._original_value = v
        outs.append(node.render())
    g._default_value = base
    g._original_value = base
    return outs


def _iter_prims(node):
    stack = list(node.stack)
    while stack:
        n = stack.pop()
        yield n
        if hasattr(n, "stack"):
            stack.extend(n.stack)


class TestRefcountParamList:
    def test_option_55_length_matches_list(self):
        f = _v4(["DHCP_Option_Refcount"])
        node = _node(f, "DHCP_Option_Refcount")
        sizes = []
        for data in _group_cases(node, "param_list_sizes"):
            opts = _walk_v4_options(data)
            assert all(ok for _, _, ok in opts), opts
            sizes.append(next(ln for code, ln, _ in opts if code == 55))
        assert sizes[0] == 4 and 99 in sizes and 255 in sizes


class TestOverloadSname:
    def test_sname_overrun_case_has_sname_parsing_flag(self):
        f = _v4(["DHCP_Option_Overload"])
        node = _node(f, "DHCP_Option_Overload")
        sname_overrun = bytes([12, 0xFF]) + b"A" * 62
        flags = set()
        for muts in node.get_mutations():
            ctx = MutationContext()
            ctx.mutations = {m.qualified_name: m for m in muts}
            data = node.render(mutation_context=ctx)
            if data[44:108] == sname_overrun:
                opts = data[240:]
                flags.add(opts[opts.index(bytes([52, 1])) + 2])
        assert flags & {2, 3}, flags


class TestRelayLengths:
    def test_relay_reply_option_9_matches_inner(self):
        data = _node(_v6(), "DHCPv6_RELAY_REPLY").render()
        i = 34
        while i < len(data):
            code = int.from_bytes(data[i : i + 2], "big")
            ln = int.from_bytes(data[i + 2 : i + 4], "big")
            assert i + 4 + ln <= len(data), (code, ln)
            i += 4 + ln
        assert i == len(data)

    def test_relay_forward_inner_is_solicit_and_options_tile(self):
        data = _node(_v6(), "DHCPv6_RELAY_FORWARD").render()
        i = 34
        codes = []
        while i < len(data):
            code = int.from_bytes(data[i : i + 2], "big")
            ln = int.from_bytes(data[i + 2 : i + 4], "big")
            codes.append(code)
            if code == 9:
                inner = data[i + 4 : i + 4 + ln]
                j, icodes = 4, []
                while j < len(inner):
                    icodes.append(int.from_bytes(inner[j : j + 2], "big"))
                    j += 4 + int.from_bytes(inner[j + 2 : j + 4], "big")
                assert j == len(inner) and 37 not in icodes
            i += 4 + ln
        assert i == len(data) and codes == [18, 9, 37]


class TestLatin1Defaults:
    def test_relay_forward_peer_address_is_link_local(self):
        data = _node(_v6(), "DHCPv6_RELAY_FORWARD").render()
        assert data[2:18] == bytes.fromhex("20010db8000100000000000000000001")
        assert data[18:34] == bytes.fromhex("fe80000000000000021122fffe334455")

    def test_dns_overflow_keeps_0xff_label_length(self):
        data = _node(_v6(), "DHCPv6_DNS_Overflow").render()
        assert b"\xff" + b"C" * 255 in data


class TestV4ReplyWait:
    def test_no_per_case_recv_timeout(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        threading.Thread(target=lambda: srv.recvfrom(4096), daemon=True).start()
        f = _v4()
        f.config.target_port = port
        f.config.recv_timeout = 3.0
        conn = f._create_socket()
        f._data_connection = lambda: conn
        f._attach_reply_policy()
        conn.open()
        try:
            t = time.time()
            conn.send(b"\x01" * 300)
            conn.recv(4096)
            assert time.time() - t < 1.0
        finally:
            conn.close()
            srv.close()


class TestV6Socket:
    def test_ipv6_target_delivers_datagram(self):
        srv = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            srv.bind(("::1", 0))
        except OSError:
            pytest.skip("no IPv6 loopback")
        srv.settimeout(3)
        f = DHCPv6Fuzzer(config=_config(srv.getsockname()[1], "::1"))
        conn = f._create_socket()
        conn.open()
        try:
            conn.send(b"\x01abc")
            assert srv.recvfrom(100)[0] == b"\x01abc"
        finally:
            conn.close()
            srv.close()

    def test_ipv4_target_still_ipv4(self):
        conn = DHCPv6Fuzzer(config=_config(547))._create_socket()
        conn.open()
        try:
            assert conn._sock.family == socket.AF_INET
        finally:
            conn.close()
