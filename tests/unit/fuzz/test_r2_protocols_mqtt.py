"""Round-2 regressions for the MQTT fuzzer's per-connection CONNECT handling.

* every boofuzz node must resolve to its RequestInfo, otherwise the node falls
  back to the READY default and gets a CONNECT prepended (duplicate CONNECT for
  the requests that fuzz CONNECT itself);
* the MQTT 5.0 PUBLISH/DISCONNECT sweeps need an established v5 session.
"""

import pytest

from oida.fuzz.core.base_fuzzer import CommonState
from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

pytestmark = pytest.mark.core

CONNECT_FUZZ_NODES = {
    "Auth_Bypass": "MQTT_Auth_Bypass",
    "Large_User_Properties": "MQTT_Large_Properties",
    "Connect_Field_Boundaries": "MQTT_Connect_Boundary",
    "Client_ID_Boundaries": "MQTT_Connect_Boundary",
    "Will_Message_Fuzzing": "MQTT_Will_Message",
    "mqtt_connect": "MQTT_Standard_Connect",
    "MQTT_V5_Connect_Malformed_Properties": "MQTT_V5_Connect_Malformed_Properties",
}
V5_SESSION = ("MQTT_Reason_Code_Sweep", "MQTT_V5_Property_Length_Lie", "MQTT_V5_Property_Malformed")


def _fuzzer():
    config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=1883, protocol_type=ProtocolType.TCP, enumerate=False
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    f = PROTOCOL_FUZZERS["mqtt"](config=config, connection_factory=MockConnectionFactory())
    f.session  # builds the nodes and registrations
    return f


def test_connect_fuzzing_nodes_resolve_to_pre_auth_requests():
    f = _fuzzer()
    for node, request in CONNECT_FUZZ_NODES.items():
        info = f._get_request_info_for_node(node)
        assert info is not None, node
        assert info.name == request
        assert info.requires_state == CommonState.PRE_AUTH, node


def test_every_connected_node_resolves_to_a_request():
    f = _fuzzer()
    session = f.session
    names = {n.name for n in session.nodes.values()} - {session.root.name}
    unresolved = {n for n in names if f._get_request_info_for_node(n) is None}
    assert not unresolved


def test_raw_packet_nodes_need_no_session():
    f = _fuzzer()
    for node in ("Quick_Packet_Coverage", "MQTT_Baseline", "Invalid_Packet_Types"):
        assert f._get_request_info_for_node(node).requires_state == CommonState.ANY


@pytest.mark.parametrize("name", V5_SESSION)
def test_v5_sweeps_require_an_authenticated_session(name):
    f = _fuzzer()
    info = f._get_request_info_for_node(name)
    assert info.requires_state == CommonState.AUTHENTICATED


class _Conn:
    _connection_generation = 1

    def __init__(self):
        self.sent = []
        self._pending = bytearray(b"\x20\x02\x00\x00")

    def send(self, data):
        self.sent.append(data)
        return len(data)

    def recv(self, n):
        out = bytes(self._pending[:n])
        del self._pending[:n]
        return out


@pytest.mark.parametrize("name", V5_SESSION)
def test_v5_sweeps_connect_with_protocol_level_5(name):
    f = _fuzzer()
    conn = _Conn()

    class _T:
        _target_connection = conn

    class _S:
        targets = [_T()]

    f._session = _S()
    assert f._ensure_state_for_request(f._get_request_info_for_node(name))
    connect = conn.sent[0]
    assert connect[0] == 0x10
    assert connect[2:9] == b"\x00\x04MQTT\x05"
