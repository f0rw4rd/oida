"""Round-2 regressions for oida.fuzz.monitors.industrial."""

import socket
import threading

from oida.fuzz.monitors.industrial import BACnetMonitor, MMSMonitor

CC = bytes.fromhex("0300000b06d00001000100")


def _mms_server(reply: bytes):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)

    def serve():
        try:
            c, _ = srv.accept()
            c.recv(256)
            c.send(CC)
            c.recv(2048)
            c.send(reply)
            c.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    return srv


def test_mms_refused_association_not_established():
    srv = _mms_server(bytes.fromhex("0300000a02f0800c0100"))
    try:
        m = MMSMonitor("127.0.0.1", srv.getsockname()[1], timeout=2)
        assert m._connect() is False
        assert m.connected is False
    finally:
        srv.close()


def test_mms_accepted_association_established():
    srv = _mms_server(bytes.fromhex("0300000c02f0800e0100000000"))
    try:
        m = MMSMonitor("127.0.0.1", srv.getsockname()[1], timeout=2)
        assert m._connect() is True
        assert m.connected is True
    finally:
        srv.close()


def test_bacnet_broadcast_iam_to_bacnet_port_is_alive():
    iam = bytes.fromhex("810b000d01001000c402000001")  # BVLC len == datagram size (13)
    dev = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dev.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    dev.bind(("127.0.0.2", 0))
    port = dev.getsockname()[1]
    dev.settimeout(5)

    def serve():
        try:
            dev.recvfrom(1500)
            # I-Am goes to the BACnet port, not the probe's source port.
            dev.sendto(iam, ("127.0.0.1", port))
        except OSError:
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        assert BACnetMonitor("127.0.0.2", port, timeout=2)._check_alive_once() is True
    finally:
        t.join(6)
        dev.close()
