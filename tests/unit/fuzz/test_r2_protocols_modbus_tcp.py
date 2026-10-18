"""Round-2 regression: FC enumeration must not send state-changing FCs by default."""

import socket
import struct
import threading

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.modbus.tcp import ModbusFuzzer

WRITE_FCS = {5, 6, 8, 15, 16, 21, 22, 23, 0x44, 0x45, 0x46, 0x47, 0x48}


def _run(options):
    seen = []
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def handle(c):
        try:
            while True:
                d = c.recv(260)
                if not d:
                    return
                tid, pid, _ln, uid = struct.unpack(">HHHB", d[:7])
                fc = d[7]
                seen.append(fc)
                c.sendall(struct.pack(">HHHBBB", tid, pid, 3, uid, fc | 0x80, 1))
        except Exception:
            pass

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except Exception:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    try:
        cfg = FuzzerConfig(
            target_ip="127.0.0.1",
            target_port=port,
            session_filename="r2_modbus_tcp_enum",
            protocol="modbus",
            enumerate=True,
            protocol_options=options,
        )
        ModbusFuzzer(cfg)
    finally:
        srv.close()
    return seen


def test_enumeration_sends_no_state_changing_fc_by_default():
    seen = _run({})
    assert seen, "enumeration should still probe read-only FCs"
    assert not (set(seen) & WRITE_FCS)


def test_enumeration_probes_writes_only_with_enable_write():
    seen = _run({"enable_write": True})
    assert WRITE_FCS <= set(seen)
