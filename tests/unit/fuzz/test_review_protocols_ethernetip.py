"""
Regression tests from the fuzzer code review of
src/oida/fuzz/protocols/ethernetip.py.

* the enable_write safety gate must cover every state-changing CIP service
* the session handle in SendRRData must belong to the fuzz TCP connection
* Get/Set_Attribute_Single must carry the attribute as an EPATH segment
* default request bodies must agree with their own declared lengths
"""

import re
import socket
import struct
import threading

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from tests.service_gate import require_service

pytestmark = pytest.mark.core

# Services that reset, stop, create, delete or write on the device.
STATE_CHANGING_SERVICES = {0x02, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0D, 0x10}

# Requests that send a state-changing service and so need enable_write.
WRITE_GATED_REQUESTS = {
    "EIP_Set_Attribute_List_OOB",
    "EIP_ForwardOpen_Malformed",
    "EIP_ConnMgr_Path_Overflow",
}


def _make_config(port=0, **options):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=port,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options = dict(options)
    return config


def _build(config, factory=None):
    fuzzer_class = PROTOCOL_FUZZERS["ethernetip"]
    if fuzzer_class is None:
        require_service("ethernetip fuzzer not available (optional dependency)")
    return fuzzer_class(config=config, connection_factory=factory or MockConnectionFactory())


def _nodes(fuzzer):
    session = fuzzer.session
    return {n.name: n for n in session.nodes.values() if n.name != session.root.name}


def _walk(block):
    yield block
    for child in getattr(block, "stack", []) or []:
        yield from _walk(child)


def _service_values(node):
    """Every value a Service-like primitive of this request can put on the wire."""
    out = []
    for p in _walk(node):
        name = getattr(p, "name", "") or ""
        if not re.fullmatch(r"(Svc\d_|\w+_)?Service", name):
            continue
        if hasattr(p, "values"):  # Group
            vals = [v[0] if isinstance(v, (bytes, bytearray)) else v for v in p.values]
            out.append((name, set(vals)))
            continue
        default = p._default_value
        if not isinstance(default, int):
            continue
        vals = {default}
        if p.fuzzable:
            vals |= {m for m in p.mutations(default) if isinstance(m, int)}
        out.append((name, vals))
    return out


# ---------------------------------------------------------------- write gate


@pytest.mark.parametrize("name", sorted(WRITE_GATED_REQUESTS))
def test_state_changing_requests_not_connected_without_enable_write(name):
    assert name not in _nodes(_build(_make_config()))
    assert name not in _nodes(_build(_make_config(enable_write=False)))


@pytest.mark.parametrize("name", sorted(WRITE_GATED_REQUESTS))
def test_state_changing_requests_connected_with_enable_write(name):
    assert name in _nodes(_build(_make_config(enable_write=True)))


def test_no_state_changing_service_reachable_without_enable_write():
    """Mutating a read-only request's Service byte must not reach Reset/Stop/
    Delete/Set_* when the operator did not opt in to writes."""
    fuzzer = _build(_make_config(enable_auth=True))
    offenders = []
    for node_name, node in _nodes(fuzzer).items():
        for prim, vals in _service_values(node):
            bad = vals & STATE_CHANGING_SERVICES
            if bad:
                offenders.append((node_name, prim, sorted(hex(b) for b in bad)))
    assert not offenders, offenders


def test_service_byte_is_fuzzable_with_enable_write():
    """The opt-in keeps the Service mutation coverage."""
    fuzzer = _build(_make_config(enable_write=True))
    vals = dict(_service_values(_nodes(fuzzer)["EIP_CIP_Get_Attribute"]))["Service"]
    assert 0x05 in vals


# ---------------------------------------------------------- session handle


class _FakeEnipServer:
    """Tracks session handles per TCP connection, like a real device."""

    def __init__(self):
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.port = self.srv.getsockname()[1]
        self.lock = threading.Lock()
        self.next_handle = 0x1000
        self.events = []  # (conn_id, kind, ok)
        self._conn_ids = 0
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.srv.close()

    def _accept(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            self._conn_ids += 1
            threading.Thread(target=self._serve, args=(c, self._conn_ids), daemon=True).start()

    @staticmethod
    def _read(c, n):
        data = b""
        while len(data) < n:
            chunk = c.recv(n - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        return data

    def _serve(self, c, cid):
        mine = set()
        try:
            while True:
                cmd, ln, sh, _st, ctx, _opt = struct.unpack("<HHII8sI", self._read(c, 24))
                body = self._read(c, ln)
                if cmd == 0x65:
                    with self.lock:
                        handle = self.next_handle
                        self.next_handle += 1
                    mine.add(handle)
                    with self.lock:
                        self.events.append((cid, "register", True))
                    c.sendall(struct.pack("<HHII8sI", 0x65, 4, handle, 0, ctx, 0) + body[:4])
                elif cmd in (0x6F, 0x70):
                    ok = sh in mine
                    with self.lock:
                        self.events.append((cid, "send", ok))
                    c.sendall(struct.pack("<HHII8sI", cmd, 0, sh, 0 if ok else 0x64, ctx, 0))
                else:
                    c.sendall(struct.pack("<HHII8sI", cmd, 0, sh, 0, ctx, 0))
        except (EOFError, OSError):
            pass
        finally:
            c.close()


@pytest.fixture
def enip_server():
    server = _FakeEnipServer()
    yield server
    server.close()


def test_cip_request_carries_handle_registered_on_fuzz_connection(enip_server):
    fuzzer = _build(_make_config(port=enip_server.port))
    node = _nodes(fuzzer)["EIP_CIP_Get_Attribute"]
    conn = fuzzer.session.targets[0]._target_connection
    conn.open()
    try:
        conn.send(node.render())
        reply = conn.recv(1024)
    finally:
        conn.close()
    status = struct.unpack_from("<I", reply, 8)[0]
    assert status == 0, f"device rejected the session handle with status {status:#x}"
    sends = [e for e in enip_server.events if e[1] == "send"]
    assert sends and all(ok for _, _, ok in sends)


def test_handle_is_reregistered_on_every_new_connection(enip_server):
    fuzzer = _build(_make_config(port=enip_server.port))
    node = _nodes(fuzzer)["EIP_CIP_Get_Attribute"]
    conn = fuzzer.session.targets[0]._target_connection
    for _ in range(2):
        conn.open()
        try:
            conn.send(node.render())
            reply = conn.recv(1024)
        finally:
            conn.close()
        assert struct.unpack_from("<I", reply, 8)[0] == 0


# --------------------------------------------------------------- encodings


def _cip_request(fuzzer, name):
    """Return the CIP request bytes (service onward) of a SendRRData request."""
    rendered = _nodes(fuzzer)[name].render()
    assert struct.unpack_from("<H", rendered, 0)[0] == 0x6F
    return rendered[24 + 6 + 10 :]


@pytest.mark.parametrize(
    "name,class_id,attr",
    [
        ("EIP_TCPIP_Object", 0xF5, 0x05),
        ("EIP_EthLink_Object", 0xF6, 0x03),
        ("EIP_CIP_Get_Attribute", 0x01, 0x01),
    ],
)
def test_get_attribute_single_encodes_attribute_in_epath(name, class_id, attr):
    cip = _cip_request(_build(_make_config()), name)
    assert cip == bytes([0x0E, 0x03, 0x20, class_id, 0x24, 0x01, 0x30, attr])


def test_set_attribute_single_encodes_attribute_in_epath():
    cip = _cip_request(_build(_make_config(enable_write=True)), "EIP_CIP_Set_Attribute")
    assert cip[:8] == bytes([0x10, 0x03, 0x20, 0x01, 0x24, 0x01, 0x30, 0x07])


def test_context_boundary_get_attribute_uses_epath_attribute():
    cip = _cip_request(_build(_make_config()), "EIP_Context_Boundary")
    assert cip[:2] == bytes([0x0E, 0x03]) and cip[6:8] == bytes([0x30, 0x01])


# ------------------------------------------------------------ declared lengths

SEND_RR_REQUESTS = [
    "EIP_Forward_Open",
    "EIP_CIP_Set_Attribute",
    "EIP_CIP_Write_Tag",
    "EIP_CIP_Read_Tag",
    "EIP_Program_Attack",
    "EIP_CIP_User_Auth",
    "EIP_CIP_Cert_Auth",
    "EIP_CIP_Key_Exchange",
    "EIP_CIP_Auth_Malformed",
]


@pytest.mark.parametrize("name", SEND_RR_REQUESTS)
def test_cpf_data_length_matches_cip_bytes(name):
    fuzzer = _build(_make_config(enable_write=True, enable_auth=True))
    rendered = _nodes(fuzzer)[name].render()
    declared = struct.unpack_from("<H", rendered, 24 + 6 + 8)[0]
    assert declared == len(rendered) - (24 + 6 + 10)


@pytest.mark.parametrize(
    "name,tag",
    [("EIP_CIP_Write_Tag", b"SAFETY_ENABLE"), ("EIP_CIP_Read_Tag", b"PASSWORD")],
)
def test_tag_path_size_and_name_length_match_symbol_segment(name, tag):
    cip = _cip_request(_build(_make_config(enable_write=True)), name)
    path_words, seg, name_len = cip[1], cip[2], cip[3]
    assert seg == 0x91
    assert cip[4 : 4 + name_len] == tag and name_len == len(tag)
    # 0x91 + length byte + name, padded to a 16-bit word
    assert path_words * 2 == 2 + name_len + (name_len & 1)
