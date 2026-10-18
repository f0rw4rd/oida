"""Regression tests for the DNP3 fuzzer review findings.

Covers the write-gate on function codes, per-16-byte link CRCs, the CROB object
header layout and the connection factory contract.
"""

import pytest
from boofuzz.mutation_context import MutationContext, mutations_list_to_dict

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.dnp3 import DNP3Fuzzer, DNP3FunctionCodes

CRC = DNP3Fuzzer._crc_calculator


def _crc(data: bytes) -> bytes:
    return CRC.checksum(data).to_bytes(2, "little")


class FakeFactory:
    def __init__(self):
        self.calls = 0

    def create_connection(self, *args, **kwargs):
        self.calls += 1

        class Conn:
            def open(self):
                pass

            def close(self):
                pass

            def send(self, data):
                pass

            def recv(self, size):
                return b""

        return Conn()


def _fuzzer(**opts):
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=20000, session_filename="dnp3_review")
    cfg.protocol_options.update(opts)
    return DNP3Fuzzer(config=cfg, connection_factory=FakeFactory())


def _requests(fz):
    return {n.name: n for n in fz.session.nodes.values() if hasattr(n, "render")}


def _render(req, mutations=None):
    return req.render(
        mutation_context=MutationContext(
            message_path=[req.name], mutations=mutations_list_to_dict(mutations or [])
        )
    )


def _parse(raw):
    """Split a frame per IEEE 1815. Returns (length_field, user_bytes, crcs_ok, trailing)."""
    assert raw[:2] == b"\x05\x64"
    assert raw[8:10] == _crc(raw[:8]), "header CRC"
    n = raw[2] - 5
    body = raw[10:]
    user = b""
    ok = True
    pos = 0
    while n > 0:
        k = min(16, n)
        chunk = body[pos : pos + k]
        ok &= body[pos + k : pos + k + 2] == _crc(chunk)
        user += chunk
        pos += k + 2
        n -= k
    return raw[2], user, ok, len(body) - pos


SAFE_FCS = {
    DNP3FunctionCodes.CONFIRM,
    DNP3FunctionCodes.READ,
    DNP3FunctionCodes.DELAY_MEASUREMENT,
    DNP3FunctionCodes.RECORD_CURRENT_TIME,
}
# every defined request FC that is not a plain read/time query
STATE_CHANGING = {
    v for k, v in vars(DNP3FunctionCodes).items() if k.isupper() and v <= 0x21 and v not in SAFE_FCS
}


def _fcs_on_wire(fz):
    seen = set()
    for req in _requests(fz).values():
        seen.add(_render(req)[12])
        for mc in req.get_mutations():
            seen.add(_render(req, mc)[12])
    return seen


def _sweep_fcs(fz):
    req = _requests(fz)["DNP3_Quick_FC_Coverage"]
    return {_render(req, mc)[12] for mc in req.get_mutations()}


class TestFunctionCodeGate:
    def test_default_sends_no_state_changing_fc(self):
        """enable_write=False: no render or mutation may carry restart/operate/delete FCs."""
        leaked = _fcs_on_wire(_fuzzer()) & STATE_CHANGING
        assert not leaked, sorted(hex(x) for x in leaked)

    def test_sweep_includes_restart_only_when_write_enabled(self):
        assert DNP3FunctionCodes.COLD_RESTART not in _sweep_fcs(_fuzzer())
        fcs = _sweep_fcs(_fuzzer(enable_write=True))
        assert DNP3FunctionCodes.COLD_RESTART in fcs
        # control/file/auth FCs still need their own opt-in
        assert DNP3FunctionCodes.DIRECT_OPERATE not in fcs
        assert DNP3FunctionCodes.DELETE_FILE not in fcs
        assert DNP3FunctionCodes.AUTHENTICATE_REQUEST not in fcs

    def test_write_only_does_not_leak_control_or_file_fcs(self):
        leaked = _fcs_on_wire(_fuzzer(enable_write=True)) & {
            DNP3FunctionCodes.DIRECT_OPERATE,
            DNP3FunctionCodes.OPERATE,
            DNP3FunctionCodes.SELECT,
            DNP3FunctionCodes.DELETE_FILE,
            DNP3FunctionCodes.OPEN_FILE,
        }
        assert not leaked, sorted(hex(x) for x in leaked)


class TestUserDataCrcs:
    # requests whose bytes are deliberately malformed (length/crc/start-bytes attacks)
    MALFORMED = {
        "DNP3_Length_Overflow",
        "DNP3_Combined_Mismatch",
        "DNP3_Invalid_Start_Bytes",
        "DNP3_DL_Bad_CRC",
        "DNP3_Object_Count_Overflow",
        "DNP3_Qualifier_Boundary",
        "DNP3_Object_Group_Boundary",
    }

    def test_every_default_frame_is_well_formed(self):
        fz = _fuzzer(enable_write=True, enable_control=True, enable_file=True, enable_auth=True)
        checked = []
        for name, req in _requests(fz).items():
            if name in self.MALFORMED:
                continue
            length, user, ok, trailing = _parse(_render(req))
            assert ok, f"{name}: user-data block CRC wrong"
            assert trailing == 0, f"{name}: {trailing} bytes outside declared length"
            assert length == 5 + len(user), name
            checked.append(name)
        # the >16 user byte requests the finding named must be among them
        for n in ("DNP3_Open_File", "DNP3_Direct_Operate", "DNP3_Auth_Request", "DNP3_Auth_Error"):
            assert n in checked

    def test_mutated_payload_keeps_valid_block_crcs(self):
        """Growing a field in a long frame must not break the per-block CRCs."""
        fz = _fuzzer(enable_write=True, enable_auth=True)
        req = _requests(fz)["DNP3_Auth_Request"]
        n = 0
        for mc in list(req.get_mutations())[:300]:
            raw = _render(req, mc)
            if raw[:2] != b"\x05\x64" or raw[8:10] != _crc(raw[:8]):
                continue  # link header itself mutated
            body = raw[10:]
            pos = 0
            while pos < len(body):
                # The last chunk may hold fewer than 16 data octets; a plain
                # body[pos:pos+16] slice would then run past it and swallow
                # its trailing CRC as if it were data.
                remaining = len(body) - pos
                data_len = 16 if remaining >= 18 else remaining - 2
                chunk = body[pos : pos + data_len]
                assert body[pos + data_len : pos + data_len + 2] == _crc(chunk)
                pos += data_len + 2
            n += 1
        assert n > 0


class TestCrobLayout:
    @pytest.mark.parametrize("name", ["DNP3_Direct_Operate", "DNP3_Select", "DNP3_Operate"])
    def test_crob_object_header_matches_qualifier(self, name):
        fz = _fuzzer(enable_write=True, enable_control=True)
        length, user, ok, trailing = _parse(_render(_requests(fz)[name]))
        assert ok and trailing == 0 and length == 5 + len(user)
        # transport, app ctrl, FC, group, variation, qualifier
        group, var, qual = user[3], user[4], user[5]
        assert (group, var) == (0x0C, 0x01)
        assert qual == 0x17  # 1-byte count, 1-byte index prefix
        count, index = user[6], user[7]
        assert (count, index) == (1, 0)
        assert len(user[8:]) == 11  # g12v1 CROB is 11 octets

    def test_analog_output_header_matches_qualifier(self):
        fz = _fuzzer(enable_write=True, enable_control=True)
        length, user, ok, trailing = _parse(_render(_requests(fz)["DNP3_Analog_Output_Write"]))
        assert ok and trailing == 0 and length == 5 + len(user)
        assert user[5] == 0x17
        assert (user[6], user[7]) == (1, 0)
        assert len(user[8:]) == 3  # 16-bit value + status


class TestConnectionFactory:
    def test_create_socket_uses_injected_factory(self):
        fz = _fuzzer()
        before = fz.connection_factory.calls
        conn = fz._create_socket()
        assert fz.connection_factory.calls == before + 1
        assert conn is not None
