"""Regression tests for review findings in the KNXnet/IP fuzzer."""

import socket
import threading

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.knx import KNXDescriptionMonitor, KNXFuzzer

pytestmark = pytest.mark.core


def _fuzzer():
    c = FuzzerConfig(
        target_ip="127.0.0.1", target_port=3671, protocol_type=ProtocolType.UDP, enumerate=False
    )
    c.log_session = False
    c.console_output = False
    c.skip_pre_send_checks = True
    c.web_interface = False
    return KNXFuzzer(config=c, connection_factory=MockConnectionFactory())


def _mutants(fuzzer):
    """Yield (request name, mutated primitive name, rendered bytes)."""
    s = fuzzer.session
    for ctx in s._generate_n_mutations(depth=1, path=None):
        node = s.nodes[ctx.message_path[-1].dst]
        s.fuzz_node = node
        data = node.render(mutation_context=ctx)
        mut = list(ctx.mutations.keys())[0].split(".")[-1] if ctx.mutations else "?"
        yield node.name, mut, data


def _render(fuzzer, name):
    for node in fuzzer.session.nodes.values():
        if node.name == name:
            return node.render()
    raise KeyError(name)


def test_sibling_mutants_sit_behind_a_valid_header_and_length():
    seen = set()
    for req, mut, data in _mutants(_fuzzer()):
        seen.add((req, mut))
        if req == "KNX_Baseline":
            continue
        if mut not in ("header_len", "protocol_version"):
            assert data[0] == 0x06 and data[1] == 0x10, (req, mut, data.hex())
        # the CRI tail legitimately changes the datagram length
        if mut != "total_length" and req not in ("KNX_Connect_CRI_Malformed",):
            if mut != "service_type":
                assert int.from_bytes(data[4:6], "big") == len(data), (req, mut, data.hex())
    # the siblings really were mutated
    assert ("KNX_HeaderLength_Boundary", "total_length") in seen
    assert ("KNX_TotalLength_Lie", "hpai_host_protocol") in seen


def test_cri_tail_mutants_carry_valid_cri_prefix():
    count = 0
    for req, mut, data in _mutants(_fuzzer()):
        if req == "KNX_Connect_CRI_Malformed" and mut == "cri_tail":
            count += 1
            # header(6) + ctrl HPAI(8) + data HPAI(8) = 22; CRI starts there
            assert data[22] == 0x04 and data[23] == 0x04 and data[24] == 0x02, data.hex()
    assert count


def test_invalid_group_values_are_still_sent_when_the_group_is_mutated():
    lens = {
        int.from_bytes(d[4:6], "big")
        for r, m, d in _mutants(_fuzzer())
        if r == "KNX_TotalLength_Lie" and m == "total_length"
    }
    assert {0x0000, 0x0006, 0xFFFF} <= lens


def test_hpai_is_route_back_so_replies_reach_the_fuzz_socket():
    f = _fuzzer()
    # HPAI 0.0.0.0:0 = answer to the UDP source
    assert _render(f, "KNX_Baseline")[6:] == b"\x08\x01" + bytes(6)
    w = _render(f, "KNX_Connect_CRI_Malformed")
    assert w[8:14] == bytes(6) and w[16:22] == bytes(6)


def _serve(reply):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(2)
    got = []

    def run():
        try:
            data, addr = srv.recvfrom(2048)
        except OSError:
            return
        got.append(data)
        if reply is not None:
            srv.sendto(reply, addr)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return srv, got, t


def test_custom_monitor_is_a_knx_probe_not_just_ping():
    mons = _fuzzer().setup_custom_monitors()
    assert [type(m) for m in mons] == [KNXDescriptionMonitor]


def test_probe_detects_wedged_listener_that_still_pings():
    srv, got, t = _serve(None)  # socket open (ICMP ok) but KNX service silent
    try:
        mon = KNXDescriptionMonitor("127.0.0.1", srv.getsockname()[1], timeout=0.3)
        assert mon._check_alive_once() is False
        t.join(2)
        assert got[0][:4] == b"\x06\x10\x02\x03"  # DESCRIPTION_REQUEST
        assert int.from_bytes(got[0][4:6], "big") == len(got[0])
        assert got[0][6:] == b"\x08\x01" + bytes(6)
    finally:
        srv.close()


def test_probe_accepts_description_response():
    srv, _, _ = _serve(b"\x06\x10\x02\x04\x00\x06")
    try:
        mon = KNXDescriptionMonitor("127.0.0.1", srv.getsockname()[1], timeout=1)
        assert mon._check_alive_once() is True
    finally:
        srv.close()


def test_probe_rejects_non_knx_reply():
    srv, _, _ = _serve(b"garbage!")
    try:
        mon = KNXDescriptionMonitor("127.0.0.1", srv.getsockname()[1], timeout=1)
        assert mon._check_alive_once() is False
    finally:
        srv.close()
