"""Round-2 regression: the mDNS liveness monitor must ask a PTR question."""

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS


def test_mdns_monitor_sends_ptr_query_for_dnssd_enumeration_name():
    config = FuzzerConfig(
        target_ip="224.0.0.251",
        target_port=5353,
        protocol_type=ProtocolType.UDP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.web_interface = False
    fuzzer = PROTOCOL_FUZZERS["mdns"](config=config, connection_factory=MockConnectionFactory())
    (mon,) = fuzzer.setup_custom_monitors()
    assert mon.qtype == 12
    # QTYPE/QCLASS are the last four bytes of the question
    assert mon._create_dns_query()[-4:] == b"\x00\x0c\x00\x01"
