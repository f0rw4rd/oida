"""Round-2 regression: CoAP Quick_Coverage Observe vectors must decode as
Observe (6) followed by Uri-Path (11), not Accept (17)."""

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

pytestmark = pytest.mark.core


def _decode_options(pkt: bytes):
    tkl = pkt[0] & 0x0F
    i, num, out = 4 + tkl, 0, []
    while i < len(pkt) and pkt[i] != 0xFF:
        d, ln = pkt[i] >> 4, pkt[i] & 0x0F
        i += 1
        if d == 13:
            d = pkt[i] + 13
            i += 1
        if ln == 13:
            ln = pkt[i] + 13
            i += 1
        num += d
        out.append((num, pkt[i : i + ln]))
        i += ln
    return out


def _all_values(fuzzer):
    vals = []
    for node in fuzzer.session.nodes.values():
        for item in getattr(node, "stack", []):
            for v in getattr(item, "stack", [item]):
                raw = getattr(v, "values", None)
                if raw:
                    vals.extend(x for x in raw if isinstance(x, bytes))
    return vals


def test_observe_vectors_use_uri_path_not_accept():
    cls = PROTOCOL_FUZZERS["coap"]
    config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=0, protocol_type=ProtocolType.UDP, enumerate=False
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    fz = cls(config=config, connection_factory=MockConnectionFactory())
    found = []
    for v in _all_values(fz):
        if len(v) > 8 and v[0] == 0x44 and v[8] in (0x60, 0x61):
            found.append(_decode_options(v))
    assert len(found) == 2
    for opts in found:
        assert [n for n, _ in opts] == [6, 11]
        assert opts[1][1] == b"sensor"
