"""Length/offset fields must equal the actual byte lengths across mutations.

Each fuzzer below used to hard-code (or mis-compute) a length so the frame
self-described the wrong size and a real parser never reached the mutated field.
These tests render the baseline plus real mutations and check the self-described
lengths against the rendered bytes.  Requests whose point is a bad length
(``*_Length_Lie``, ``*_Mismatch``, ...) are intentionally not asserted.
"""

import itertools
import struct

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

MAX_MUTATIONS = 60


def build(proto, port, options=None, ptype=ProtocolType.TCP):
    config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=port, protocol_type=ptype, enumerate=False
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options.update(options or {})
    return PROTOCOL_FUZZERS[proto](config=config, connection_factory=MockConnectionFactory())


def node_of(fz, name):
    return next(n for n in fz.session.nodes.values() if getattr(n, "name", "") == name)


def renders(node, limit=MAX_MUTATIONS):
    yield "default", node.render()
    for mutation in itertools.islice(node.get_mutations(), limit):
        yield repr(mutation)[:80], node.render(MutationContext(mutation))


def renders_of(node, field_suffix, limit=MAX_MUTATIONS):
    """Renders of mutations that target a field whose qualified name ends in ``field_suffix``."""
    n = 0
    for mutation in node.get_mutations():
        if not any(m.qualified_name.endswith(field_suffix) for m in mutation):
            continue
        yield node.render(MutationContext(mutation))
        n += 1
        if n >= limit:
            return


def check_all(fz, name, check, limit=MAX_MUTATIONS, minimum=3):
    node = node_of(fz, name)
    n = 0
    for label, data in renders(node, limit):
        try:
            check(data)
        except AssertionError as exc:
            raise AssertionError(f"{name} [{label}]: {exc}") from exc
        n += 1
    assert n >= minimum
    return n


# --------------------------------------------------------------------------
# DICOM
# --------------------------------------------------------------------------
def _dicom_items(data: bytes, pos: int, end: int):
    """Walk UL variable items [type, 0, len16, value] and assert they tile [pos, end)."""
    items = []
    while pos < end:
        assert pos + 4 <= end, "truncated item header"
        itype, ln = data[pos], struct.unpack(">H", data[pos + 2 : pos + 4])[0]
        assert pos + 4 + ln <= end, f"item 0x{itype:02x} overruns its container"
        items.append((itype, data[pos + 4 : pos + 4 + ln]))
        pos += 4 + ln
    assert pos == end
    return items


def _assert_pdu(data: bytes, ptype: int):
    assert data[0] == ptype
    assert struct.unpack(">I", data[2:6])[0] == len(data) - 6, "PDU length != body length"


def _assert_dicom_assoc(data: bytes):
    _assert_pdu(data, 0x01)
    items = _dicom_items(data, 6 + 68, len(data))
    assert [t for t, _ in items][-1] == 0x50


def _assert_dicom_presctx(data: bytes):
    _assert_pdu(data, 0x01)
    if len(data) > 0xFFFF:  # 16-bit item lengths cannot describe it; clamped
        return
    _assert_dicom_assoc(data)
    items = _dicom_items(data, 6 + 68, len(data))
    pc = [v for t, v in items if t == 0x20][-1]
    sub = _dicom_items(pc, 4, len(pc))
    assert [t for t, _ in sub] == [0x30, 0x40]


def _assert_dicom_traversal(data: bytes):
    _assert_pdu(data, 0x04)
    assert struct.unpack(">I", data[6:10])[0] == len(data) - 10, "PDV length != body"
    cmd = data[12:]  # after pdv length(4) + ctx id + msg control
    g, e, ln = struct.unpack("<HHI", cmd[:8])
    assert (g, e, ln) == (0, 0, 4)
    group_len = struct.unpack("<I", cmd[8:12])[0]
    assert group_len == len(cmd) - 12, "command group length != following elements"
    pos = 12
    last = None
    while pos < len(cmd):
        g, e, ln = struct.unpack("<HHI", cmd[pos : pos + 8])
        assert pos + 8 + ln <= len(cmd), "element overruns command set"
        last = (e, cmd[pos + 8 : pos + 8 + ln])
        pos += 8 + ln
    assert pos == len(cmd)
    assert last[0] == 0x1000


@pytest.fixture(scope="module")
def dicom_fuzzer():
    return build("dicom", 104)


@pytest.mark.parametrize(
    "name,check",
    [
        ("DICOM_PresContext_Overflow", _assert_dicom_presctx),
        ("DICOM_CStore_UID_Traversal", _assert_dicom_traversal),
        ("DICOM_AETitle_Overflow", lambda d: _assert_pdu(d, 0x01)),
    ],
)
def test_dicom_framing_recomputed(dicom_fuzzer, name, check):
    check_all(dicom_fuzzer, name, check)


def test_dicom_traversal_payload_reaches_wire_whole(dicom_fuzzer):
    """The UID element carries the full traversal string (not truncated by a stale length)."""
    data = node_of(dicom_fuzzer, "DICOM_CStore_UID_Traversal").render()
    assert data.endswith(b"../../../../etc/passwd")


# --------------------------------------------------------------------------
# DNP3 (link-layer LEN = 5 + user-data bytes; CRC after header and each 16-byte block)
# --------------------------------------------------------------------------
DNP3_REQUESTS = [
    "DNP3_Quick_FC_Coverage",
    "DNP3_Object_Count_Overflow",
    "DNP3_Qualifier_Boundary",
    "DNP3_Object_Group_Boundary",
    "DNP3_IIN_Master",
]


def _assert_dnp3_link(data: bytes):
    assert data[:2] == b"\x05\x64"
    user = data[2] - 5
    assert user > 0
    blocks = (user + 15) // 16
    assert len(data) == 10 + user + 2 * blocks, (
        f"link LEN {data[2]} implies {10 + user + 2 * blocks} bytes, rendered {len(data)}"
    )


@pytest.mark.parametrize("name", DNP3_REQUESTS)
def test_dnp3_link_length_matches_user_data(name):
    node = node_of(build("dnp3", 20000), name)
    n = 0
    for label, data in renders(node):
        if ".Length" in label:  # the helper-built Length byte is itself a fuzz target
            continue
        try:
            _assert_dnp3_link(data)
        except AssertionError as exc:
            raise AssertionError(f"{name} [{label}]: {exc}") from exc
        n += 1
    assert n >= 3


# --------------------------------------------------------------------------
# IPv4
# --------------------------------------------------------------------------
def test_ipv4_basic_total_length_matches_datagram():
    fz = build("ipv4", 0, {"include_ethernet": False}, ptype=ProtocolType.RAW)

    def check(data):
        assert data[0] == 0x45
        total = struct.unpack(">H", data[2:4])[0]
        assert total == len(data), f"Total_Length {total} != datagram {len(data)}"
        acc = sum(struct.unpack(">10H", data[:20]))
        while acc >> 16:
            acc = (acc & 0xFFFF) + (acc >> 16)
        assert acc == 0xFFFF, "IPv4 header checksum invalid"

    node = node_of(fz, "IPv4_Basic")
    check(node.render())
    n = 0
    for data in renders_of(node, "Payload.Data"):
        check(data)
        n += 1
    assert n >= 10, "payload mutations must be exercised (lengths vary)"
