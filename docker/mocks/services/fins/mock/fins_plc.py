#!/usr/bin/env python3
"""Mock Omron FINS PLC for OIDA integration tests.

Speaks real FINS framing on both transports (port from FINS_PORT, default
9600 in-container):
  - UDP: one datagram per 10-byte-header FINS frame
  - TCP: 16-byte FINS/TCP header + node-address handshake (cmd 0 -> cmd 1)

Commands implemented (read-only model):
  0101 MEMORY AREA READ      - word and bit areas over a small register map
  0501 CONTROLLER DATA READ  - model "CJ2M-CPU31", version "04.10"
  0601 CONTROLLER STATUS READ - status=run, mode=RUN, zero error words

Anything else answers end code 0401 (undefined command), like a real unit.
"""

import os
import socket
import struct
import threading

PORT = int(os.environ.get("FINS_PORT", "9600"))

MODEL = b"CJ2M-CPU31"
VERSION = b"04.10"

# Word register map: (area_code, address) -> 16-bit value. Mirrors a small
# running process: DM100..102 counters, CIO0 bitfield.
WORDS = {
    (0x82, 100): 10,
    (0x82, 101): 20,
    (0x82, 102): 30,
    (0xB0, 0): 0x0005,  # CIO 0: bits 0 and 2 set
    (0xB1, 0): 0x0102,  # W0
    (0xB2, 0): 0x0304,  # H0
}

# bit-code -> word-code (FINS bit areas read bits of the parent word).
BIT_TO_WORD = {0x30: 0xB0, 0x31: 0xB1, 0x32: 0xB2, 0x33: 0xB3, 0x02: 0x82}

FINS_TCP_MAGIC = b"FINS"
FINS_TCP_HEADER = struct.Struct(">4sIII")


def handle_frame(frame: bytes) -> bytes:
    """Given a raw FINS command frame, produce the raw response frame."""
    if len(frame) < 12:
        return b""
    _icf, _rsv, gct = frame[0], frame[1], frame[2]
    dna, da1, da2, sna, sa1, sa2, sid = frame[3:10]
    mrc, src = frame[10], frame[11]
    body = frame[12:]
    # Response header: swap source/destination, set the response ICF bit.
    header = bytes((0xC0, 0x00, gct, sna, sa1, sa2, dna, da1, da2, sid))
    end = b"\x00\x00"
    payload = b""
    if (mrc, src) == (0x01, 0x01):  # memory area read
        area, addr, bit, count = struct.unpack(">BHBH", body[:6])
        if area in BIT_TO_WORD:
            word_code = BIT_TO_WORD[area]
            payload = bytes(
                (WORDS.get((word_code, addr), 0) >> (bit + i)) & 1 for i in range(count)
            )
        else:
            payload = b"".join(
                struct.pack(">H", WORDS.get((area, addr + i), 0)) for i in range(count)
            )
    elif (mrc, src) == (0x05, 0x01):  # controller data read
        payload = MODEL.ljust(20, b"\x00") + VERSION.ljust(20, b"\x00")
    elif (mrc, src) == (0x06, 0x01):  # controller status read
        payload = struct.pack(">BBHH", 0x01, 0x04, 0, 0)  # run / RUN mode
    else:
        end = b"\x04\x01"  # undefined command
    return header + bytes((mrc, src)) + end + payload


def serve_udp() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", PORT))
    sock.settimeout(0.5)
    print(f"fins-mock: UDP listening on {PORT}", flush=True)
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            return
        response = handle_frame(data)
        if response:
            sock.sendto(response, addr)


def _recv_exactly(conn: socket.socket, n: int) -> bytes:
    chunks = b""
    while len(chunks) < n:
        chunk = conn.recv(n - len(chunks))
        if not chunk:
            raise ConnectionError("closed")
        chunks += chunk
    return chunks


def serve_tcp() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", PORT))
    sock.listen(8)
    print(f"fins-mock: TCP listening on {PORT}", flush=True)
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            return
        threading.Thread(target=_tcp_client, args=(conn,), daemon=True).start()


def _tcp_client(conn: socket.socket) -> None:
    with conn:
        conn.settimeout(10)
        try:
            while True:
                header = _recv_exactly(conn, FINS_TCP_HEADER.size)
                _magic, length, command, _err = FINS_TCP_HEADER.unpack(header)
                body = _recv_exactly(conn, length - 8)
                if command == 0:  # node-address handshake
                    reply = FINS_TCP_HEADER.pack(FINS_TCP_MAGIC, 16, 1, 0)
                    conn.sendall(reply + struct.pack(">II", 42, 1))
                elif command == 2:
                    response = handle_frame(body)
                    reply = FINS_TCP_HEADER.pack(FINS_TCP_MAGIC, 8 + len(response), 2, 0)
                    conn.sendall(reply + response)
        except (OSError, ConnectionError, struct.error):
            return


if __name__ == "__main__":
    threading.Thread(target=serve_udp, daemon=True).start()
    serve_tcp()
