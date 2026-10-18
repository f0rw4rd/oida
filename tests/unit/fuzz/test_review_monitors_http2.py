"""Regression tests for HTTP2Monitor liveness probing and probe evidence."""

import socket
import threading
import time

import h2.config
import h2.connection

from oida.fuzz.monitors.http2 import HTTP2Monitor


def _serve_split_acks(ls):
    c, _ = ls.accept()
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
    conn.initiate_connection()
    c.sendall(conn.data_to_send())
    c.settimeout(5)
    first = True
    while True:
        try:
            d = c.recv(65535)
        except OSError:
            break
        if not d:
            break
        conn.receive_data(d)
        out = conn.data_to_send()
        if out:
            c.sendall(out)
        if first:
            first = False
            time.sleep(0.2)
    c.close()


def test_ping_ack_in_later_segment_is_alive():
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(1)
    threading.Thread(target=_serve_split_acks, args=(ls,), daemon=True).start()
    m = HTTP2Monitor("127.0.0.1", ls.getsockname()[1], timeout=2.0)
    try:
        assert m.establish_baseline() is True
        assert m._probe_verdict == "alive"
    finally:
        m._disconnect()
        ls.close()


def test_refused_connect_is_dead_verdict():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    m = HTTP2Monitor("127.0.0.1", port, timeout=1.0)
    assert m._check_alive_once() is False
    assert m._probe_verdict == "dead"


def test_silent_server_is_unresponsive_not_dead():
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(1)

    def srv():
        c, _ = ls.accept()
        c2 = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
        c2.initiate_connection()
        c.sendall(c2.data_to_send())
        time.sleep(3)
        c.close()

    threading.Thread(target=srv, daemon=True).start()
    m = HTTP2Monitor("127.0.0.1", ls.getsockname()[1], timeout=0.5)
    try:
        assert m._check_alive_once() is False
        assert m._probe_verdict == "unresponsive"
    finally:
        m._disconnect()
        ls.close()


def test_failed_connect_leaves_no_stale_socket_and_recovers_after_restart():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()  # port is now closed

    m = HTTP2Monitor("127.0.0.1", port, timeout=0.5)
    calls = []
    real_connect = m._connect

    def counting_connect():
        calls.append(1)
        return real_connect()

    m._connect = counting_connect
    for _ in range(3):
        assert m._check_alive_once() is False
        assert m._sock is None and m._h2_conn is None
    assert len(calls) == 3  # every check retried the network

    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port))
    ls.listen(1)
    threading.Thread(target=_serve_split_acks, args=(ls,), daemon=True).start()
    try:
        assert m._check_alive_once() is True
    finally:
        m._disconnect()
        ls.close()
