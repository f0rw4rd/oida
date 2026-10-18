"""Replies are read to their final "NNN " line even when split across segments."""

import socket
import threading
import time

from oida.fuzz.core.auth import UsernamePasswordAuth
from oida.fuzz.core.connections.stateful import BannerConnection


def _serve(script):
    """script: list of ("send", bytes) / ("sleep", secs) / ("recv",) steps."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        c, _ = srv.accept()
        try:
            for step in script:
                if step[0] == "send":
                    c.sendall(step[1])
                elif step[0] == "sleep":
                    time.sleep(step[1])
                else:
                    c.recv(4096)
            time.sleep(0.3)
        finally:
            c.close()
            srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def _auth(script):
    port = _serve(script)
    conn = BannerConnection("127.0.0.1", port, expected_prefix=b"220", max_retries=0)
    conn.open()
    try:
        return UsernamePasswordAuth("u", "p").authenticate(conn), conn.server_info["banner"]
    finally:
        conn.close()


def test_single_segment_control():
    ok, _ = _auth(
        [
            ("send", b"220 Ready\r\n"),
            ("recv",),
            ("send", b"331 pw\r\n"),
            ("recv",),
            ("send", b"230 in\r\n"),
        ]
    )
    assert ok


def test_multiline_greeting_split_across_segments():
    ok, banner = _auth(
        [
            ("send", b"220-Welcome\r\n"),
            ("sleep", 0.3),
            ("send", b"220 Ready\r\n"),
            ("recv",),
            ("send", b"331 pw\r\n"),
            ("recv",),
            ("send", b"230 in\r\n"),
        ]
    )
    assert ok
    assert banner.endswith("220 Ready")


def test_user_reply_split_mid_code():
    ok, _ = _auth(
        [
            ("send", b"220 Ready\r\n"),
            ("recv",),
            ("send", b"33"),
            ("sleep", 0.2),
            ("send", b"1 need pass\r\n"),
            ("recv",),
            ("send", b"230 in\r\n"),
        ]
    )
    assert ok


def test_pass_reply_multiline_split():
    ok, _ = _auth(
        [
            ("send", b"220 Ready\r\n"),
            ("recv",),
            ("send", b"331 pw\r\n"),
            ("recv",),
            ("send", b"230-Hello\r\n"),
            ("sleep", 0.2),
            ("send", b"230 in\r\n"),
        ]
    )
    assert ok


def test_leftover_bytes_kept_for_next_read():
    port = _serve([("send", b"220 Ready\r\n331 pw\r\n"), ("recv",)])
    conn = BannerConnection("127.0.0.1", port, expected_prefix=b"220", max_retries=0)
    conn.open()
    try:
        assert conn._send_command(b"USER u\r\n", [331])[0] == 331
    finally:
        conn.close()
