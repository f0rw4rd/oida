"""CVE-2024-38063 patterns are IPv6 extension headers; the ICMPv6 socket cannot
emit them, so the request must not be advertised or connected."""

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

pytestmark = pytest.mark.core


def _cfg():
    cfg = FuzzerConfig(
        target_ip="::1", target_port=0, protocol_type=ProtocolType.ICMPV6, enumerate=False
    )
    cfg.log_session = cfg.console_output = cfg.web_interface = False
    cfg.skip_pre_send_checks = True
    return cfg


def test_cve_2024_38063_not_connected_on_icmpv6_socket():
    fuzzer = PROTOCOL_FUZZERS["icmpv6"](config=_cfg(), connection_factory=MockConnectionFactory())
    names = {n.name for n in fuzzer.session.nodes.values()}
    assert "ICMPv6_Windows_IPv6_RCE" not in names
    assert "ICMPv6_Echo_Request" in names
