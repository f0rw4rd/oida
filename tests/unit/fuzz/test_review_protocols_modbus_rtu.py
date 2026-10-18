"""Regression tests for review findings in fuzz/protocols/modbus/rtu.py."""

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.core.connections.tcp import RealConnectionFactory
from oida.fuzz.protocols.modbus.rtu import ModbusRTUFuzzer

WRITE_FCS = {0x05, 0x06, 0x0F, 0x10, 0x16, 0x17}
# Diagnostics sub-functions that change slave state
STATE_SUBFUNCS = {0x0001, 0x0004, 0x000A}


class _Conn:
    def open(self):
        pass

    def close(self):
        pass

    def send(self, data):
        pass

    def recv(self, size):
        return b""


class _Factory:
    def create_connection(self, *a, **k):
        return _Conn()


def _build(options=None, target_ip="/dev/ttyUSB0", target_port=0):
    cfg = FuzzerConfig(
        target_ip=target_ip,
        target_port=target_port,
        session_filename="/tmp/rtu_review_test",
        protocol_options=dict(options or {}),
    )
    return ModbusRTUFuzzer(config=cfg, connection_factory=_Factory())


def _requests(fuzzer):
    fuzzer.session  # triggers _define_protocol on the real session
    reqs = {}

    def cap(*a, **k):
        reqs[a[-1].name] = a[-1]

    fuzzer.session.connect = cap
    fuzzer._define_protocol()
    return reqs


def _frames(req):
    """Every frame the request would put on the wire, one per mutation."""
    out = []
    for m in req.get_mutations():
        out.append(bytes(req.render(MutationContext(mutations={x.qualified_name: x for x in m}))))
    return out


def test_exception_status_frame_is_addressed_to_slave():
    reqs = _requests(_build({"slave_address": 5}))
    frame = bytes(reqs["RTU_Read_Exception_Status"].render())
    assert frame[:2] == b"\x05\x07"
    assert frame[2:] == _build()._calculate_modbus_crc(frame[:2])


@pytest.mark.parametrize("opts", [{}, {"enable_write": False}])
def test_no_write_capable_request_without_enable_write(opts):
    reqs = _requests(_build(opts))
    for name in (
        "RTU_Oversized_PDU",
        "RTU_Byte_Count_Mismatch",
        "RTU_Coil_Value_Boundary",
        "RTU_Write_Single",
        "RTU_Broadcast_Write",
    ):
        assert name not in reqs
    # No frame in any remaining request may carry a state-changing FC
    for name, req in reqs.items():
        for fr in [bytes(req.render())] + _frames(req):
            if len(fr) > 1 and name != "RTU_Slave_Address_Overflow":
                assert fr[1] not in WRITE_FCS, (name, fr.hex())
    quick = {fr[1] for fr in _frames(reqs["RTU_Quick_FC_Coverage"])}
    assert not quick & WRITE_FCS
    diag = {int.from_bytes(fr[2:4], "big") for fr in _frames(reqs["RTU_Diagnostics"])}
    assert not diag & STATE_SUBFUNCS


def test_write_capable_requests_present_with_enable_write():
    reqs = _requests(_build({"enable_write": True, "enable_broadcast": True}))
    for name in ("RTU_Oversized_PDU", "RTU_Coil_Value_Boundary", "RTU_Broadcast_Write"):
        assert name in reqs
    quick = {fr[1] for fr in _frames(reqs["RTU_Quick_FC_Coverage"])}
    assert WRITE_FCS <= quick


def test_broadcast_write_needs_both_flags():
    reqs = _requests(_build({"enable_broadcast": True, "enable_write": False}))
    assert "RTU_Broadcast_Write" not in reqs


def test_default_group_values_reach_the_wire():
    reqs = _requests(_build({"enable_write": True}))
    quick = [fr[1] for fr in _frames(reqs["RTU_Quick_FC_Coverage"])]
    assert len(quick) == 16 and 0x01 in quick
    crcs = {fr[-2:] for fr in _frames(reqs["RTU_CRC_Attack"])}
    assert b"\x00\x00" in crcs and len(crcs) == 4
    trunc = {fr[1:-2] for fr in _frames(reqs["RTU_Frame_Truncation"])}
    assert b"\x03" in trunc and len(trunc) == 4


def test_baseline_read_is_sent():
    reqs = _requests(_build())
    frames = _frames(reqs["RTU_Baseline"])
    assert bytes.fromhex("010300000001840a") in frames


def test_monitor_gets_parsed_serial_target():
    mon = _build(target_ip="/dev/ttyUSB0:19200:8e1").setup_custom_monitors()[0]
    assert mon.host == "/dev/ttyUSB0"
    assert (mon.baudrate, mon.bytesize, mon.parity, mon.stopbits) == (19200, 8, "E", 1)


def test_monitor_explicit_options_override_target_string():
    f = _build({"baudrate": 38400}, target_ip="/dev/ttyUSB0:19200:8e1")
    mon = f.setup_custom_monitors()[0]
    assert mon.baudrate == 38400 and mon.parity == "E"


def test_tcp_transport_without_port_uses_502_everywhere():
    f = _build({"transport": "tcp"}, target_ip="10.0.0.5", target_port=0)
    conn = RealConnectionFactory().create_connection(f.config)
    assert conn.port == 502
    assert f.setup_custom_monitors()[0].tcp_port == 502


def test_string_options_from_cli_are_coerced():
    f = _build(
        {
            "timeout": "1.5",
            "baudrate": "19200",
            "monitor_timeout": "2.5",
            "monitor_retry_count": "3",
        }
    )
    assert f.config.get_option("timeout") == 1.5
    assert f.frame_gap == pytest.approx(11.0 / 19200 * 3.5)
    mon = f.setup_custom_monitors()[0]
    assert mon.timeout == 2.5 and mon.baudrate == 19200 and mon.retry_count == 3
