"""Review regressions for the MC scanner/runner (loopback TCP, no docker)."""

import argparse
import socket
import struct
import threading
from unittest.mock import MagicMock

import pytest

from oida.protocols.mc.cli_runner import mc as McConnection
from oida.protocols.mc.scanner import MCScanner, McError

pytestmark = pytest.mark.core

HDR = b"\xd0\x00\x00\xff\xff\x03\x00"


def _frame(status=0, data=b""):
    return HDR + struct.pack("<HH", 2 + len(data), status) + data


def _server(handler):
    """handler(cmd, request) -> bytes to send, or None to just close."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def run():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return

            def h(c=c):
                try:
                    while True:
                        d = c.recv(4096)
                        if not d:
                            return
                        cmd = struct.unpack("<H", d[11:13])[0] if len(d) >= 13 else 0
                        out = handler(cmd, d)
                        if out is None:
                            c.close()
                            return
                        c.sendall(out)
                except OSError:
                    pass

            threading.Thread(target=h, daemon=True).start()

    threading.Thread(target=run, daemon=True).start()
    return srv, srv.getsockname()[1]


@pytest.fixture
def serve():
    servers = []

    def make(handler):
        srv, port = _server(handler)
        servers.append(srv)
        return port

    yield make
    for s in servers:
        s.close()


CPU = _frame(0, b"Q06UDVCPU".ljust(16) + b"\x63\x02")


def _plc(status_for_cmd=None, overrides=None):
    status_for_cmd = status_for_cmd or {}
    overrides = overrides or {}

    def handler(cmd, _req):
        if cmd in overrides:
            return overrides[cmd]
        if cmd == 0x0101:
            return CPU
        return _frame(status_for_cmd.get(cmd, 0))

    return handler


def _scanner(port):
    s = MCScanner({"rhost": "127.0.0.1"})
    s.configure("127.0.0.1", port, 2)
    return s


def _conn(port, **kw):
    a = dict(
        confirm=True,
        plc_type="Q",
        read_words=None,
        read_bits=None,
        remote_run=False,
        remote_stop=False,
        remote_pause=False,
        remote_reset=False,
        remote_latchclear=False,
        remote_lock=False,
        remote_unlock=False,
        clear_mode=0,
        force_exec=False,
        mc_password="",
        timeout=2,
        port=port,
    )
    a.update(kw)
    inst = McConnection.__new__(McConnection)
    inst.args = argparse.Namespace(**a)
    inst.protocol_name = "MC"
    inst.default_port = 5007
    inst.host = inst.ip = "127.0.0.1"
    inst.scanner = None
    inst._mc_response_seen = False
    inst.logger = MagicMock()
    inst.results = {
        "host": "127.0.0.1",
        "ip": "127.0.0.1",
        "protocol": "MC",
        "port": port,
        "success": None,
        "error": None,
        "data": {},
    }
    inst.require_confirm = lambda *a, **k: True
    return inst


BAD_REPLIES = {
    "empty": None,
    "short": b"\xd0\x00\x00",
    "bad_subheader": b"\x50\x00\x00\xff\xff\x03\x00\x02\x00\x00\x00",
    "length_mismatch": HDR + struct.pack("<HH", 40, 0),
}


class TestReplyValidation:
    @pytest.mark.parametrize("name", BAD_REPLIES)
    def test_identity_rejects_bad_reply(self, serve, name):
        port = serve(_plc(overrides={0x0101: BAD_REPLIES[name]}))
        s = _scanner(port)
        try:
            with pytest.raises(McError):
                s.read_identity()
        finally:
            s.disconnect(None)

    @pytest.mark.parametrize("name", BAD_REPLIES)
    def test_word_read_rejects_bad_reply(self, serve, name):
        port = serve(_plc(overrides={0x0401: BAD_REPLIES[name]}))
        s = _scanner(port)
        try:
            with pytest.raises(McError):
                s.read_words("D0", 4)
        finally:
            s.disconnect(None)

    @pytest.mark.parametrize("name", BAD_REPLIES)
    def test_bit_read_rejects_bad_reply(self, serve, name):
        port = serve(_plc(overrides={0x0401: BAD_REPLIES[name]}))
        s = _scanner(port)
        try:
            with pytest.raises(McError):
                s.read_bits("M0", 4)
        finally:
            s.disconnect(None)

    @pytest.mark.parametrize("name", BAD_REPLIES)
    def test_remote_stop_rejects_bad_reply(self, serve, name):
        port = serve(_plc(overrides={0x1002: BAD_REPLIES[name]}))
        s = _scanner(port)
        try:
            with pytest.raises(McError):
                s.remote_stop()
        finally:
            s.disconnect(None)

    def test_empty_cpu_type_rejected(self, serve):
        port = serve(_plc(overrides={0x0101: _frame(0, b"\x00" * 16 + b"\x63\x02")}))
        s = _scanner(port)
        try:
            with pytest.raises(McError, match="empty CPU type"):
                s.read_identity()
        finally:
            s.disconnect(None)

    def test_runner_empty_reply_fails(self, serve):
        port = serve(_plc(overrides={0x0101: None}))
        c = _conn(port)
        c.proto_flow()
        assert c.results["success"] is False

    def test_split_frame_is_reassembled(self, serve):
        def handler(cmd, _req):
            return CPU

        port = serve(handler)
        s = _scanner(port)
        try:
            assert s.read_identity()["cpu_type"] == "Q06UDVCPU"
        finally:
            s.disconnect(None)


class TestRemoteOps:
    def test_rejected_stop_stamps_failure(self, serve):
        port = serve(_plc({0x1002: 0x4031}))
        c = _conn(port, remote_stop=True)
        c.proto_flow()
        assert "error" in c.results["data"]["remote_ops"][0]
        assert c.results["success"] is False

    def test_bad_password_value_error_stamps_failure(self, serve):
        port = serve(_plc())
        c = _conn(port, remote_unlock=True, mc_password="")
        c.proto_flow()
        assert c.results["success"] is False

    def test_password_end_code_is_a_finding_not_a_failure(self, serve):
        # 0xC810 (wrong remote password) proves a password is configured:
        # that answer is the probe result, so the scan stays successful.
        port = serve(_plc({0x1630: 0xC810}))  # 0x1630 = remote unlock
        c = _conn(port, remote_unlock=True, mc_password="9999")
        c.proto_flow()
        assert c.results["data"]["remote_ops"][0]["end_code"] == "0xC810"
        assert c.results["success"] is None

    def test_successful_stop_still_succeeds(self, serve):
        port = serve(_plc())
        c = _conn(port, remote_stop=True)
        c.proto_flow()
        assert c.results["success"] is None
        assert "error" not in c.results["data"]["remote_ops"][0]

    def test_reset_end_code_surfaces(self, serve):
        port = serve(_plc({0x1006: 0x4031}))
        s = _scanner(port)
        try:
            s.connect()
            with pytest.raises(McError) as ei:
                s.remote_reset()
            assert ei.value.end_code == "0x4031"
        finally:
            s.disconnect(None)

    def test_reset_runner_reports_error(self, serve):
        port = serve(_plc({0x1006: 0x4031}))
        c = _conn(port, remote_reset=True)
        c.proto_flow()
        assert c.results["data"]["remote_ops"][0]["end_code"] == "0x4031"
        assert c.results["success"] is False

    def test_reset_accepted_by_eof(self, serve):
        port = serve(_plc(overrides={0x1006: None}))
        s = _scanner(port)
        try:
            s.connect()
            assert s.remote_reset() is None  # CPU dropped the link: accepted
            assert s._client is None  # session dropped so the next op reconnects
        finally:
            s.disconnect(None)

    def test_reset_accepted_with_ok_reply(self, serve):
        port = serve(_plc())
        s = _scanner(port)
        try:
            s.connect()
            assert s.remote_reset() is None
            assert s._client is None
        finally:
            s.disconnect(None)
