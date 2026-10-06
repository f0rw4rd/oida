#!/usr/bin/env python3
"""Mock Mitsubishi MELSEC MC-protocol (SLMP 3E, binary) PLC.

Written from the 3E binary frame layout that pymcprotocol implements
and parses; the real client decodes every byte, so a malformed frame
makes it fail, not a stub agree with us.

Commands implemented:
  0x0101 read CPU type        - "Q06UDVCPU" / code 0x0263
  0x0401 batch read           - words (subcommand 0x0000, D=0xA8) and bits
                                (subcommand 0x0001, M=0x90)
  0x0403 random read          - word + dword devices
  0x1401 batch write (words)  - applies to the register map (test path only)
  Remote ops, recorded in a state file and answered with end code 0:
    0x1001 remote run  0x1002 remote stop   0x1003 remote pause
    0x1005 latchclear  0x1006 remote reset
    0x1630 unlock     0x1631 lock
  (command numbers as pymcprotocol's Type3E sends them for Q-series)
Anything else answers end code 0xC059 (device unsupported), like a real CPU.

Frame layout (binary 3E, Q series)::

    request                                  response
    [0:2]   0x5000 (big endian)              [0:2]   0xD000 (big endian)
    [2]     network                          [2]     network
    [3]     pc                               [3]     pc
    [4:6]   dest_moduleio  (LE)              [4:6]   dest_moduleio (LE)
    [6]     dest_modulesta                   [6]     dest_modulesta
    [7:9]   length (LE)                      [7:9]   length (LE)
    [9:11]  timer (LE)                       [9:11]  end code (LE, 0 = OK)
    [11:13] command (LE)                     [11:]   data
    [13:15] subcommand (LE)
    [15:]   payload
"""

import os
import socket
import socketserver
import struct
import threading

PORT = int(os.environ.get("MC_PORT", "5007"))

DEVICE_D = 0xA8
DEVICE_M = 0x90

# Seeded banks with distinct ramps so reading the wrong device or offset is
# visible rather than plausible. D100 = 4242 landmark; D101 negative (client
# decodes words as signed).
WORDS: dict[int, int] = {addr: 1000 + addr for addr in range(200)}
WORDS[100] = 4242
WORDS[101] = -7
BITS: dict[int, bool] = {addr: addr % 3 == 0 for addr in range(64)}

CPU_TYPE = "Q06UDVCPU"
CPU_CODE = 0x0263

END_CODE_OK = 0x0000
END_CODE_UNSUPPORTED = 0xC059

_SUBHEADER_RESPONSE = 0xD000

# Remote-op state (what the gated scanner path sees).
LOCK_FILE = "/tmp/mc_state.txt"


def _device(payload: bytes, offset: int) -> tuple[int, int]:
    """Decode one Q-series device spec: 3-byte LE number + 1-byte code."""
    number = int.from_bytes(payload[offset : offset + 3], "little")
    code = payload[offset + 3]
    return number, code


def _response(data: bytes, end_code: int = END_CODE_OK) -> bytes:
    return (
        _SUBHEADER_RESPONSE.to_bytes(2, "big")
        + bytes([0x00, 0xFF])  # network, pc
        + struct.pack("<H", 0x03FF)  # dest_moduleio
        + bytes([0x00])  # dest_modulesta
        + struct.pack("<H", 2 + len(data))
        + struct.pack("<H", end_code)
        + data
    )


def _record(op: str) -> None:
    with open(LOCK_FILE, "a") as f:
        f.write(op + "\n")


def _handle(request: bytes) -> bytes:
    if len(request) < 15 or request[0:2] != b"\x50\x00":
        return _response(b"", END_CODE_UNSUPPORTED)

    command = struct.unpack_from("<H", request, 11)[0]
    subcommand = struct.unpack_from("<H", request, 13)[0]
    payload = request[15:]

    if command == 0x0101:  # read CPU type
        return _response(CPU_TYPE.encode("ascii").ljust(16, b"\x00") + struct.pack("<H", CPU_CODE))

    if command == 0x0401:  # batch read
        number, code = _device(payload, 0)
        size = struct.unpack_from("<H", payload, 4)[0]
        if subcommand == 0x0000:  # word units
            if code != DEVICE_D:
                return _response(b"", END_CODE_UNSUPPORTED)
            data = b"".join(struct.pack("<h", WORDS.get(number + i, 0)) for i in range(size))
            return _response(data)
        if subcommand == 0x0001:  # bit units - two bits per byte, high nibble first
            if code != DEVICE_M:
                return _response(b"", END_CODE_UNSUPPORTED)
            packed = bytearray((size + 1) // 2)
            for i in range(size):
                if BITS.get(number + i, False):
                    packed[i // 2] |= 1 << (4 if i % 2 == 0 else 0)
            return _response(bytes(packed))
        return _response(b"", END_CODE_UNSUPPORTED)

    if command == 0x0403:  # random read
        word_count, dword_count = payload[0], payload[1]
        offset = 2
        data = b""
        for _ in range(word_count):
            number, _code = _device(payload, offset)
            offset += 4
            data += struct.pack("<h", WORDS.get(number, 0))
        for _ in range(dword_count):
            number, _code = _device(payload, offset)
            offset += 4
            low = WORDS.get(number, 0) & 0xFFFF
            high = WORDS.get(number + 1, 0) & 0xFFFF
            # Unsigned: a top-bit-set high word would break a signed <i pack.
            data += struct.pack("<I", (high << 16) | low)
        return _response(data)

    if command == 0x1401:  # batch write (word units)
        number, code = _device(payload, 0)
        size = struct.unpack_from("<H", payload, 4)[0]
        if code != DEVICE_D:
            return _response(b"", END_CODE_UNSUPPORTED)
        for i in range(size):
            WORDS[number + i] = struct.unpack_from("<h", payload, 6 + i * 2)[0]
        _record("batch_write")
        return _response(b"")

    remote_ops = {
        0x1001: "remote_run",
        0x1002: "remote_stop",
        0x1003: "remote_pause",
        0x1005: "remote_latchclear",
        0x1006: "remote_reset",
        0x1630: "remote_unlock",
        0x1631: "remote_lock",
    }
    if command in remote_ops:
        _record(remote_ops[command])
        return _response(b"")

    return _response(b"", END_CODE_UNSUPPORTED)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn: socket.socket = self.request
        while True:
            try:
                request = conn.recv(4096)
            except OSError:
                return
            if not request:
                return
            conn.sendall(_handle(request))


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    print(f"mc-mock: TCP listening on {PORT}", flush=True)
    with _Server(("0.0.0.0", PORT), _Handler) as server:
        server.serve_forever()
