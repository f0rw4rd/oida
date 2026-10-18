"""Regression tests for monitors/industrial.py review findings."""

import socket
import struct
import threading

from oida.fuzz.monitors.industrial import BACnetMonitor, MMSMonitor, ModbusMonitor


class _Server:
    """Localhost TCP stub; ``handler(server, conn)`` runs once per connection."""

    def __init__(self, handler):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        self.handler = handler
        self.seen = []
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            try:
                self.handler(self, c)
            except Exception:
                pass
            finally:
                c.close()

    def close(self):
        self.srv.close()


def _strict_iso_mms(server, c):
    """ISO 8327 server: first SPDU must be CONNECT (0x0D), then GT/DT."""
    c.recv(256)
    c.send(bytes([3, 0, 0, 11, 6, 0xD0, 0, 0, 0, 1, 0]))
    d = c.recv(2048)
    server.seen.append(d)
    if d[7:8] != b"\x0d":
        return
    c.send(bytes([3, 0, 0, 12, 2, 0xF0, 0x80, 0x0E, 0, 0, 0, 0]))
    d = c.recv(2048)
    server.seen.append(d)
    if d[7:11] != b"\x01\x00\x01\x00":
        return
    c.send(bytes([3, 0, 0, 15, 2, 0xF0, 0x80, 0x01, 0, 0x01, 0, 0x61, 0x02, 0x30, 0x00]))


def test_mms_monitor_speaks_session_presentation_acse():
    srv = _Server(_strict_iso_mms)
    try:
        m = MMSMonitor("127.0.0.1", srv.port, timeout=2.0)
        assert m._check_alive_once() is True
        assert srv.seen[0][7] == 0x0D
        assert srv.seen[1][7:11] == b"\x01\x00\x01\x00"
    finally:
        srv.close()


def _unit_strict_modbus(unit):
    def handler(server, c):
        req = c.recv(256)
        server.seen.append(req)
        if len(req) < 12 or req[6] != unit:
            return
        resp = req[:4] + struct.pack(">H", 5) + bytes([unit, 0x03, 0x02, 0x00, 0x01])
        c.send(resp)

    return handler


def test_modbus_monitor_probes_configured_unit():
    srv = _Server(_unit_strict_modbus(17))
    try:
        m = ModbusMonitor("127.0.0.1", srv.port, timeout=1.0, unit_id=17)
        assert m._check_alive_once() is True
        assert srv.seen[0][6] == 17
    finally:
        srv.close()


def test_modbus_monitor_default_unit_is_one():
    srv = _Server(_unit_strict_modbus(1))
    try:
        m = ModbusMonitor("127.0.0.1", srv.port, timeout=1.0)
        assert m._check_alive_once() is True
    finally:
        srv.close()


def _free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_bacnet_monitor_dead_local_target_not_alive_from_own_who_is():
    # Nothing listens: the monitor binds the BACnet port itself and its own
    # Who-Is (0x81 BVLC) loops back; that must not be taken as an I-Am.
    m = BACnetMonitor("127.0.0.1", _free_udp_port(), timeout=0.5)
    assert m._check_alive_once() is False


def test_bacnet_monitor_accepts_real_i_am_reply():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    srv.settimeout(2)
    port = srv.getsockname()[1]
    i_am = bytes.fromhex("810b00100108001000c4020000012200")

    def answer():
        try:
            _, addr = srv.recvfrom(1500)
            srv.sendto(i_am, addr)
        except OSError:
            pass

    th = threading.Thread(target=answer, daemon=True)
    th.start()
    try:
        m = BACnetMonitor("127.0.0.1", port, timeout=1.0)
        assert m._check_alive_once() is True
    finally:
        th.join(3)
        srv.close()
