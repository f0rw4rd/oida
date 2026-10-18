"""Regression tests for modbus/pdu.py review findings."""

import pytest
from boofuzz import Request
from boofuzz.mutation_context import MutationContext

from oida.fuzz.protocols.modbus import pdu
from oida.fuzz.protocols.modbus.tcp import ModbusFuzzer

# Program start/stop/upload FCs: state-changing, must not go on the wire
# unless enable_write (mirrors _ENUM_STATE_CHANGING_FCS in tcp.py).
_PROGRAM_FCS = {0x44, 0x45, 0x46, 0x47}


def _request(name, pdu_block):
    f = ModbusFuzzer.__new__(ModbusFuzzer)
    f.unit_id = 1
    return Request(name, children=(f._create_mbap_header(), pdu_block))


def _fc_bytes(req):
    """Every Function_Code byte (offset 7, past the 7-byte MBAP) across the
    default render plus every mutation."""
    fcs = {req.render()[7]}
    for m in req.mutations(None):
        fcs.add(req.render(MutationContext(m))[7])
    return fcs


def test_user_defined_read_only_omits_program_fcs():
    fcs = _fc_bytes(_request("r", pdu.create_user_defined_pdu(enable_write=False)))
    assert not (_PROGRAM_FCS & fcs), sorted(_PROGRAM_FCS & fcs)


def test_user_defined_enable_write_includes_program_fcs():
    fcs = _fc_bytes(_request("r", pdu.create_user_defined_pdu(enable_write=True)))
    assert _PROGRAM_FCS <= fcs, sorted(_PROGRAM_FCS - fcs)


@pytest.mark.parametrize(
    "builder,fc",
    [
        (pdu.create_read_exception_status_pdu, b"\x07"),
        (pdu.create_get_comm_event_counter_pdu, b"\x0b"),
        (pdu.create_get_comm_event_log_pdu, b"\x0c"),
        (pdu.create_report_slave_id_pdu, b"\x11"),
    ],
)
def test_parameterless_fc_has_mutations_behind_mbap(builder, fc):
    req = _request("r", builder())
    assert req.num_mutations() > 0
    assert req.render() == b"\x00\x01\x00\x00\x00\x02\x01" + fc


def test_file_record_default_is_consistent_write():
    out = Request("R", children=(pdu.create_file_record_pdu(),)).render()
    assert out[0:1] == b"\x15"
    assert len(out) == 2 + out[1]
    assert out[1] == 7 + 2 * int.from_bytes(out[7:9], "big")
