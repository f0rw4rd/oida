"""Round-2 regressions for the IEC 104 fuzzer."""

from types import SimpleNamespace

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections.base import MockConnectionFactory
from oida.fuzz.protocols.iec104 import IEC104Fuzzer

COMMAND_REQUESTS = [
    "C_SE_NA_1",
    "C_SE_NB_1",
    "C_SE_NC_1",
    "C_BO_NA_1",
    "C_SE_TA_1",
    "C_SE_TB_1",
    "C_SE_TC_1",
    "C_BO_TA_1",
    "C_CS_NA_1",
    "P_ME_NA_1",
    "P_ME_NB_1",
    "P_ME_NC_1",
    "ATTACK_UnauthorizedCommand",
    "ATTACK_RapidCmd_0",
]


@pytest.fixture(scope="module")
def fuzzer():
    return IEC104Fuzzer(
        FuzzerConfig(target_ip="192.168.1.100", target_port=2404, protocol_type=ProtocolType.TCP),
        connection_factory=MockConnectionFactory(),
    )


@pytest.mark.parametrize("name", COMMAND_REQUESTS)
def test_command_asdus_use_activation_cot(fuzzer, name):
    nodes = {v.name: v for v in fuzzer.session.nodes.values() if hasattr(v, "render")}
    b = nodes[name].render()
    b = bytes(getattr(b, "data", b))
    assert b[8:10] == b"\x06\x00", (name, b.hex())


@pytest.mark.parametrize(
    "name",
    [
        "STARTDT_Fuzz",
        "TESTFR_Fuzz",
        "STOPDT",
        "S_Frame_Fuzz",
        "ATTACK_MalformedAPCI",
        "ATTACK_ResetFlood_3",
        "ATTACK_InvalidSeqNum",
    ],
)
def test_control_octet_fuzz_requests_skip_sequence_stamping(fuzzer, name):
    session = SimpleNamespace(fuzz_node=SimpleNamespace(name=name, mutant=None))
    assert fuzzer._request_fuzzes_sequence(session) is True


def test_ordinary_request_still_stamped(fuzzer):
    session = SimpleNamespace(fuzz_node=SimpleNamespace(name="C_SC_NA_1", mutant=None))
    assert fuzzer._request_fuzzes_sequence(session) is False
