"""Review regressions for the mDNS fuzzer's rendered wire bytes."""

import struct

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS


def _render(name: str) -> bytes:
    config = FuzzerConfig(
        target_ip="224.0.0.251",
        target_port=5353,
        protocol_type=ProtocolType.UDP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    fuzzer = PROTOCOL_FUZZERS["mdns"](config=config, connection_factory=MockConnectionFactory())
    for node in fuzzer.session.nodes.values():
        if getattr(node, "name", None) == name:
            return node.render()
    raise AssertionError(f"no request {name}")


def _read_name(data: bytes, off: int):
    """Decode a DNS name; return (labels, offset after name, pointers followed)."""
    labels, end, jumps = [], None, 0
    while True:
        n = data[off]
        if n == 0:
            return labels, (off + 1 if end is None else end), jumps
        if n & 0xC0 == 0xC0:
            ptr = struct.unpack(">H", data[off : off + 2])[0] & 0x3FFF
            if end is None:
                end = off + 2
            assert ptr < off, "forward/self pointer"
            off, jumps = ptr, jumps + 1
            continue
        labels.append(data[off + 1 : off + 1 + n])
        off += 1 + n


def test_malformed_header_is_12_bytes_with_declared_counts():
    data = _render("Malformed_Header")
    assert len(data) == 12
    _id, _flags, qd, an, ns, ar = struct.unpack(">6H", data)
    assert (qd, an, ns, ar) == (0xFFFF,) * 4


def test_standard_response_rrs_parse_with_valid_ptr_rdata():
    data = _render("Standard_Response")
    qd, an, ns, ar = struct.unpack(">4H", data[4:12])
    off = 12
    for _ in range(qd):
        _, off, _ = _read_name(data, off)
        off += 4
    for _ in range(an + ns + ar):
        _, off, _ = _read_name(data, off)
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off : off + 10])
        off += 10
        assert rtype == 12  # PTR
        labels, end, _ = _read_name(data, off)
        assert labels and end == off + rdlen, "RDLENGTH must span exactly one PTR name"
        off += rdlen
    assert off == len(data)


def test_nested_compression_follows_pointer_chain_in_qname():
    data = _render("Nested_Compression")
    qd = struct.unpack(">H", data[4:6])[0]
    off, max_jumps = 12, 0
    for _ in range(qd):
        labels, off, jumps = _read_name(data, off)
        assert labels == [b"local"]
        qtype, qclass = struct.unpack(">HH", data[off : off + 4])
        assert (qtype, qclass) == (1, 1)
        off += 4
        max_jumps = max(max_jumps, jumps)
    assert off == len(data)
    assert max_jumps >= 3
