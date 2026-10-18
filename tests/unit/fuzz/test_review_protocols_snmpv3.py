"""Regression tests for snmpv3 review findings."""

import socket
import threading

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS


def _fuzzer(port=161, **opts):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=port,
        protocol_type=ProtocolType.UDP,
        enumerate=False,
        protocol_options=opts,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    return PROTOCOL_FUZZERS["snmpv3"](config=config, connection_factory=MockConnectionFactory())


def _node(fz, name):
    return next(n for n in fz.session.nodes.values() if getattr(n, "name", "") == name)


def test_health_probe_answered_by_v3_only_agent():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.settimeout(5)

    def run():
        try:
            d, a = srv.recvfrom(4096)
        except OSError:
            return
        # v3-only agent: only a message whose version INTEGER is 3 is answered
        if d[4] == 3:
            srv.sendto(b"\x30\x03\x02\x01\x03", a)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    try:
        mon = _fuzzer(port).setup_custom_monitors()[0]
        mon.timeout = 2
        assert mon._check_alive_once() is True
    finally:
        t.join(6)
        srv.close()


@pytest.mark.parametrize(
    "name",
    ["SNMPv3_Authenticated", "SNMPv3_GetNextRequest", "SNMPv3_SetRequest", "SNMPv3_GetBulkRequest"],
)
@pytest.mark.parametrize("level,flag", [(1, 0x04), (2, 0x05), (3, 0x07)])
def test_security_level_sets_msgflags(name, level, flag):
    data = _node(_fuzzer(security_level=level, enable_set=True), name).render()
    assert (b"\x04\x01" + bytes([flag]) + b"\x02\x01\x03") in data


@pytest.mark.parametrize("level,flag", [(1, 0x00), (2, 0x01), (3, 0x03)])
def test_trap_msgflags_not_reportable(level, flag):
    data = _node(_fuzzer(security_level=level), "SNMPv3_Trap").render()
    assert (b"\x04\x01" + bytes([flag]) + b"\x02\x01\x03") in data


def _ber_check(data, pos, end):
    """Walk BER TLVs in data[pos:end]; return an error string or None."""
    while pos < end:
        if pos + 2 > end:
            return f"truncated header at {pos}"
        tag = data[pos]
        first = data[pos + 1]
        pos += 2
        if first & 0x80:
            n = first & 0x7F
            if n == 0 or pos + n > end:
                return f"bad length octets {first:#x} at {pos - 1}"
            length = int.from_bytes(data[pos : pos + n], "big")
            pos += n
        else:
            length = first
        if pos + length > end:
            return f"tag {tag:#x} length {length} overruns {end - pos}"
        if tag & 0x20:
            err = _ber_check(data, pos, pos + length)
            if err:
                return err
        pos += length
    return None


@pytest.mark.parametrize("name", ["SNMPv3_Discovery", "SNMPv3_Authenticated"])
def test_mutations_render_valid_ber_lengths(name):
    node = _node(_fuzzer(), name)
    bad = []
    count = 0
    for muts in node.get_mutations():
        # OID1_Value carries its own TLV, so mutating it intentionally breaks BER
        if muts[0].qualified_name.endswith(".OID1_Value"):
            continue
        count += 1
        mc = MutationContext()
        mc.mutations = {m.qualified_name: m for m in muts}
        data = node.render(mutation_context=mc)
        err = _ber_check(data, 0, len(data))
        if err:
            bad.append(err)
    assert count >= 1000
    assert not bad, f"{len(bad)}/{count} BER-invalid renders, e.g. {bad[:3]}"
