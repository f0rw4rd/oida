"""ConnectionHelper.create_tcp_socket must reach an IPv6 target (C9)."""

import socket

import pytest

from oida.utils.protocol_helpers import ConnectionHelper

pytestmark = pytest.mark.core


@pytest.mark.skipif(not socket.has_ipv6, reason="no IPv6 support in this environment")
def test_connects_over_ipv6():
    server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        server.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback not available")
    server.listen(1)
    port = server.getsockname()[1]
    try:
        client = ConnectionHelper.create_tcp_socket("::1", port, timeout=2)
        try:
            conn, _ = server.accept()
            conn.close()
            assert client.family == socket.AF_INET6
        finally:
            client.close()
    finally:
        server.close()


def test_connects_over_ipv4():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    try:
        client = ConnectionHelper.create_tcp_socket("127.0.0.1", port, timeout=2)
        try:
            conn, _ = server.accept()
            conn.close()
            assert client.family == socket.AF_INET
        finally:
            client.close()
    finally:
        server.close()
