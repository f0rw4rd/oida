"""Round-2 regression tests for HTTP2Fuzzer (HPACK fragments, padded DATA length)."""

import hpack

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections.base import MockConnectionFactory
from oida.fuzz.protocols.http2 import HTTP2Fuzzer, _hpack_encode


def _fuzzer():
    cfg = FuzzerConfig(
        target_ip="127.0.0.1", target_port=9, protocol_type=ProtocolType.TCP, enumerate=False
    )
    cfg.log_session = False
    cfg.console_output = False
    cfg.skip_pre_send_checks = True
    cfg.web_interface = False
    return HTTP2Fuzzer(cfg, MockConnectionFactory())


def test_hpack_blocks_concatenate_without_size_update():
    blk = _hpack_encode([(":method", "GET")]) + _hpack_encode([(":path", "/")])
    assert blk[:1] != b"\x20"
    decoded = hpack.Decoder().decode(blk)
    assert [tuple(h) for h in decoded] == [(":method", "GET"), (":path", "/")]


def test_padded_data_length_matches_payload():
    f = _fuzzer()
    node = next(n for n in f.session.nodes.values() if n.name == "http2_padded_data")
    d = node.render()
    assert int.from_bytes(d[:3], "big") == len(d) - 9
    pad = d[9]
    assert d[-pad:] == b"\x00" * pad
