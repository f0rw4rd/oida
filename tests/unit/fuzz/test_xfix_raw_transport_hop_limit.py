"""Raw-transport fixes: ICMPv6 hop limit reaches the socket, CVE-2024-38063
patterns are not sent as mislabelled ICMPv6 body data."""

import socket
from unittest.mock import MagicMock, patch

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.core.connections.raw_socket import RawSocketConnection
from oida.fuzz.core.connections.tcp import RealConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

pytestmark = pytest.mark.core


def _cfg(**opts):
    cfg = FuzzerConfig(
        target_ip="::1", target_port=0, protocol_type=ProtocolType.ICMPV6, enumerate=False
    )
    cfg.log_session = cfg.console_output = cfg.web_interface = False
    cfg.skip_pre_send_checks = True
    cfg.protocol_options.update(opts)
    return cfg


def _hop_opts(conn):
    sock = MagicMock()
    with patch("socket.socket", return_value=sock):
        conn.open()
    return {
        c.args[1]: c.args[2]
        for c in sock.setsockopt.call_args_list
        if c.args[0] == socket.IPPROTO_IPV6
    }


def test_icmpv6_socket_gets_hop_limit_255_by_default():
    fuzzer = PROTOCOL_FUZZERS["icmpv6"](config=_cfg(), connection_factory=MockConnectionFactory())
    conn = RealConnectionFactory().create_connection(fuzzer.config)
    opts = _hop_opts(conn)
    assert opts[socket.IPV6_UNICAST_HOPS] == 255
    assert opts[socket.IPV6_MULTICAST_HOPS] == 255


def test_icmpv6_socket_honours_hop_limit_option():
    conn = RealConnectionFactory().create_connection(_cfg(hop_limit="64"))
    assert _hop_opts(conn)[socket.IPV6_UNICAST_HOPS] == 64


def test_hop_limit_out_of_range_rejected():
    with pytest.raises(ValueError):
        RawSocketConnection("::1", protocol="icmpv6", hop_limit=256)


def test_icmpv6_without_hop_limit_keeps_kernel_default():
    assert _hop_opts(RawSocketConnection("::1", protocol="icmpv6")) == {}
