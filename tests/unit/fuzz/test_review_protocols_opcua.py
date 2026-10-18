"""Regression tests for the OPC UA fuzzer review findings (rendered wire bytes)."""

import struct

import pytest
from boofuzz import Request

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.opcua import OPCUAFuzzer
from oida.fuzz.protocols.opcua_constants import OPCUASecurityPolicies

pytestmark = pytest.mark.core

# asyncua ObjectIds *_Encoding_DefaultBinary values
USERNAME_TOKEN_ENC = 324
READ_RAW_DETAILS_ENC = 649
UPDATE_DATA_DETAILS_ENC = 682
MDNS_CONFIG_ENC = 12901


def _fuzzer(target_ip="192.168.100.50", **options):
    cfg = FuzzerConfig(
        target_ip=target_ip,
        target_port=4840,
        protocol_type=ProtocolType.TCP,
        log_session=False,
        console_output=False,
        skip_pre_send_checks=True,
        web_interface=False,
        enumerate=False,
    )
    for k, v in options.items():
        cfg.protocol_options[k] = v
    return OPCUAFuzzer(config=cfg, connection_factory=MockConnectionFactory())


def _requests(fuzzer):
    return {v.name: v for v in fuzzer.session.nodes.values() if isinstance(v, Request)}


def _render(fuzzer, name):
    return bytes(_requests(fuzzer)[name].render())


def _four_byte_nodeids(data):
    """Every 4-byte-NodeId id (01 00 lo hi) present in data, as ints."""
    return {
        struct.unpack_from("<H", data, i + 2)[0]
        for i in range(len(data) - 3)
        if data[i] == 0x01 and data[i + 1] == 0x00
    }


# ---------------------------------------------------------------------------
# ExtensionObject TypeIds must be Encoding_DefaultBinary ids
# ---------------------------------------------------------------------------


def test_username_token_uses_encoding_default_binary_id():
    f = _fuzzer(opcua_username="admin", opcua_password="x")
    data = _render(f, "OPCUA_ActivateSession_AuthFuzz")
    ids = _four_byte_nodeids(data)
    assert USERNAME_TOKEN_ENC in ids
    assert 322 not in ids


@pytest.mark.parametrize(
    "name,good,bad",
    [
        ("OPCUA_HistoryRead", READ_RAW_DETAILS_ENC, 641),
        ("OPCUA_HistoryUpdate", UPDATE_DATA_DETAILS_ENC, 680),
        ("OPCUA_RegisterServer2", MDNS_CONFIG_ENC, 12891),
    ],
)
def test_extension_object_ids_are_encoding_ids(name, good, bad):
    f = _fuzzer()
    reqs = _requests(f)
    match = [n for n in reqs if n.replace("_", "").lower() == name.replace("_", "").lower()]
    if not match:
        match = [
            n
            for n in reqs
            if name.split("_", 1)[1].lower().replace("_", "") in n.lower().replace("_", "")
        ]
    assert match, sorted(reqs)
    ids = _four_byte_nodeids(bytes(reqs[match[0]].render()))
    assert good in ids
    assert bad not in ids


# ---------------------------------------------------------------------------
# State_Confusion MSG carries the channel/token/sequence header and real ids
# ---------------------------------------------------------------------------


def test_state_confusion_has_secure_conversation_header():
    f = _fuzzer()
    f.secure_channel_id = 0x11223344
    f.token_id = 0x55667788
    data = _render(f, "OPCUA_State_Confusion")
    assert data[:3] == b"MSG"
    assert struct.unpack_from("<I", data, 8)[0] == 0x11223344
    assert struct.unpack_from("<I", data, 12)[0] == 0x55667788
    # SequenceNumber, RequestId precede the service TypeId
    assert data[24:26] == b"\x01\x00"
    assert struct.unpack_from("<H", data, 26)[0] == 631  # ReadRequest


def test_state_confusion_service_ids_are_real_encodings():
    from oida.fuzz.protocols.opcua_constants import OPCUAServiceIds as S

    f = _fuzzer()
    node = _requests(f)["OPCUA_State_Confusion"]
    seen = set()
    for blk in node.stack:
        for prim in getattr(blk, "stack", []):
            if getattr(prim, "name", "") == "Service_Id":
                for v in [prim.original_value(), *prim.values]:
                    seen.add(struct.unpack_from("<H", v, 2)[0])
    assert seen == {
        S.READ_REQUEST,
        S.BROWSE_REQUEST,
        S.WRITE_REQUEST,
        S.CALL_REQUEST,
        S.CREATE_SUBSCRIPTION_REQUEST,
        S.CLOSE_SESSION_REQUEST,
    }


# ---------------------------------------------------------------------------
# Quick_Coverage HEL size matches the bytes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ip", ["10.0.0.1", "192.168.100.50", "255.255.255.255"])
def test_quick_coverage_hello_size_matches_length(ip):
    data = _render(_fuzzer(target_ip=ip), "OPCUA_Quick_Coverage")
    assert data[:3] == b"HEL"
    assert struct.unpack_from("<I", data, 4)[0] == len(data)


def test_quick_coverage_hello_size_with_custom_endpoint():
    data = _render(_fuzzer(endpoint_url="opc.tcp://example.invalid:4840/x"), "OPCUA_Quick_Coverage")
    assert struct.unpack_from("<I", data, 4)[0] == len(data)


# ---------------------------------------------------------------------------
# security_policy / security_mode reach the OPN
# ---------------------------------------------------------------------------


def test_security_policy_and_mode_reach_open_channel():
    f = _fuzzer(security_policy="Basic256Sha256", security_mode="SignAndEncrypt")
    data = _render(f, "OPCUA_OpenSecureChannel_Baseline")
    assert OPCUASecurityPolicies.BASIC256SHA256.encode() in data
    assert OPCUASecurityPolicies.NONE.encode() not in data
    # SecurityMode DWord = 3 sits right before the null ClientNonce and lifetime
    assert data[-12:-8] == struct.pack("<I", 3)


def test_default_open_channel_is_policy_none():
    data = _render(_fuzzer(), "OPCUA_OpenSecureChannel_Baseline")
    assert OPCUASecurityPolicies.NONE.encode() in data
    assert data[-12:-8] == struct.pack("<I", 1)


# ---------------------------------------------------------------------------
# HEL/OPN handshake precedes MSG / OPN on each connection
# ---------------------------------------------------------------------------


class _ScriptedTarget:
    """Stands in for the boofuzz Target (the network boundary)."""

    def __init__(self, replies):
        self.sent = []
        self._replies = list(replies)

    def send(self, data):
        self.sent.append(bytes(data))

    def recv(self, max_bytes=None):
        return self._replies.pop(0) if self._replies else b""


def _opn_response(channel_id, token_id):
    pol = OPCUASecurityPolicies.NONE.encode()
    body = struct.pack("<I", channel_id)
    body += struct.pack("<I", len(pol)) + pol + struct.pack("<ii", -1, -1)
    body += struct.pack("<II", 1, 1) + bytes([1, 0]) + struct.pack("<H", 449)
    body += struct.pack("<QIIB", 0, 1, 0, 0) + struct.pack("<i", -1) + bytes([0, 0, 0])
    body += struct.pack("<I", 0)
    body += struct.pack("<IIQI", channel_id, token_id, 0, 3600000) + struct.pack("<i", -1)
    return b"OPNF" + struct.pack("<I", 8 + len(body)) + body


def _edge_callback(fuzzer, name):
    node = _requests(fuzzer)[name]
    edges = fuzzer.session.edges_from(fuzzer.session.root.id)
    return [e.callback for e in edges if e.dst == node.id][0]


def test_msg_request_gets_hello_then_opn_before_send():
    f = _fuzzer()
    cb = _edge_callback(f, "OPCUA_Read")
    assert cb is not None
    ack = b"ACKF" + struct.pack("<I", 28) + b"\x00" * 20
    target = _ScriptedTarget([ack, _opn_response(0xAABBCCDD, 0x01020304)])
    cb(target, None, session=f.session)
    assert [m[:4] for m in target.sent] == [b"HELF", b"OPNF"]
    assert f.secure_channel_id == 0xAABBCCDD
    assert f.token_id == 0x01020304
    # The MSG that follows is rendered with the ids this connection was issued
    data = _render(f, "OPCUA_Read")
    assert struct.unpack_from("<I", data, 8)[0] == 0xAABBCCDD
    assert struct.unpack_from("<I", data, 12)[0] == 0x01020304


def test_opn_request_gets_hello_only():
    f = _fuzzer()
    cb = _edge_callback(f, "OPCUA_OpenSecureChannel_Fuzz")
    ack = b"ACKF" + struct.pack("<I", 28) + b"\x00" * 20
    target = _ScriptedTarget([ack])
    cb(target, None, session=f.session)
    assert [m[:4] for m in target.sent] == [b"HELF"]


def test_hello_requests_are_sent_bare():
    f = _fuzzer()
    assert _edge_callback(f, "OPCUA_Hello_Baseline") is None
    assert _edge_callback(f, "OPCUA_Quick_Coverage") is None


def test_handshake_hello_declares_its_own_length():
    f = _fuzzer()
    hello = f._build_hello()
    assert struct.unpack_from("<I", hello, 4)[0] == len(hello)
    opn = f._build_open_channel()
    assert struct.unpack_from("<I", opn, 4)[0] == len(opn)


def test_handshake_without_ack_does_not_raise():
    f = _fuzzer()
    cb = _edge_callback(f, "OPCUA_Read")
    target = _ScriptedTarget([b"ERRF" + struct.pack("<I", 16) + b"\x00" * 8])
    cb(target, None, session=f.session)
    assert [m[:4] for m in target.sent] == [b"HELF"]
