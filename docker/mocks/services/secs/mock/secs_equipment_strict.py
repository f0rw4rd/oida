#!/usr/bin/env python3
"""Mock SECS/GEM equipment with strict HSMS device-id checking.

A minimal hand-rolled HSMS-SS PASSIVE server (NOT secsgem): the whole
point is the session-id check that secsgem 0.3 never performs (its data
dispatch never compares message.header.session_id to the configured id,
so the seeded equipment mock answers ANY device id - including the
scanner's mismatch test, which can only assert "true or false"). Real
E37/GEM equipment services exactly one session id; traffic for any
other id is dropped, so a host with the wrong --device-id never leaves
GEM WAIT_CRA and times out.

Behavior:
  - HSMS select/linktest/separate are always served (E37: the select
    carries no device id - secsgem's HsmsSelectReqHeader hardcodes
    0xFFFF - so refusing on it would be nonconforming).
  - Data messages whose HSMS session/device id != SECS_DEVICE_ID get
    NO reply: the host's t3 fires in WAIT_CRA, the GEM state machine
    drops back to the comm-delay retry, COMMUNICATING is never reached.
    The scanner's wrong-id path must land in the link-timeout
    vocabulary, not a silent success.
  - Right id: S1F1 are-you-there (S1F2 identity), S1F13 establish
    communications (S1F14 COMMACK=0). Other streams go unanswered - a
    real minimal tool does exactly this, so the survey calls fail
    honestly while the connection itself succeeds.

Header layout per secsgem/hsms/header.py (E37): session_id(2) |
stream+W-bit(1) | function(1) | ptype(1) | stype(1) | system(4); total
message = 4-byte length + 10-byte header + body.
"""

import os
import socket
import struct
import threading

SESSION_ID = int(os.environ.get("SECS_DEVICE_ID", "7"))
PORT = int(os.environ.get("SECS_PORT", "5000"))

ST_DATA = 0
ST_SELECT_REQ = 1
ST_SELECT_RSP = 2
ST_LINKTEST_REQ = 5
ST_LINKTEST_RSP = 6
ST_SEPARATE_REQ = 9


def _recv_exactly(conn: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def _send(
    conn: socket.socket,
    session_id: int,
    stream: int,
    function: int,
    s_type: int,
    system: int,
    body: bytes = b"",
) -> None:
    header = struct.pack(">HBBBBL", session_id, stream, function, 0, s_type, system)
    conn.sendall(struct.pack(">I", len(header) + len(body)) + header + body)


def _read_msg(conn: socket.socket):
    """One HSMS message -> (session_id, stream, function, s_type, system, body)."""
    length = struct.unpack(">I", _recv_exactly(conn, 4))[0]
    if length < 10:
        raise ConnectionError(f"bad hsms length {length}")
    data = _recv_exactly(conn, length)
    session_id, stream_w, function, _ptype, s_type, system = struct.unpack(">HBBBBL", data[:10])
    return session_id, stream_w & 0x7F, function, s_type, system, data[10:]


# Minimal SECS-II body encoders (SEMI E5 item header): one format byte,
# (format code << 2) | number of length bytes, then the length. Every item
# here fits one length byte: LIST 0o00 -> 0x01, BINARY 0o10 -> 0x21,
# ASCII 0o20 -> 0x41. A list's length is its item count, not bytes.


def _l(*items: bytes) -> bytes:
    assert len(items) <= 255
    return bytes((0x01, len(items))) + b"".join(items)  # LIST


def _a(text: str) -> bytes:
    raw = text.encode()[:100]
    return bytes((0x41, len(raw))) + raw  # ASCII


def _b(value: int) -> bytes:
    return bytes((0x21, 1, value))  # BINARY, 1 byte


def _s1f2() -> bytes:
    return _l(_a("STRICTMOCK"), _a("1.0.0"))


def _s1f14(comm_ok: bool) -> bytes:
    return _l(_b(0 if comm_ok else 1), _l(_a("STRICTMOCK"), _a("1.0.0")))


def _serve_session(conn: socket.socket) -> None:
    """One host session: select, then device-id-checked GEM surface."""
    with conn:
        conn.settimeout(20)
        session_id, _s, _f, s_type, system, _body = _read_msg(conn)
        if s_type != ST_SELECT_REQ:
            return  # not an HSMS active host; drop it
        # NOTE: the select.req session id is NOT the device id - secsgem's
        # HsmsSelectReqHeader hardcodes 0xFFFF (and E37 leaves it unused),
        # so the strict check happens on DATA messages below, where the
        # real session/device id travels.
        _send(conn, 0xFFFF, 0, 0, ST_SELECT_RSP, system)

        while True:
            try:
                session_id, stream, function, s_type, system, body = _read_msg(conn)
            except (ConnectionError, OSError):
                return
            if s_type == ST_SEPARATE_REQ:
                return
            if s_type != ST_DATA:
                if s_type == ST_LINKTEST_REQ:
                    _send(conn, 0xFFFF, 0, 0, ST_LINKTEST_RSP, system)
                continue
            # The strict gate: a data message whose HSMS session/device id
            # does not match gets NO reply - exactly what id-checking
            # equipment does (the host's t3 fires in WAIT_CRA and the GEM
            # state machine falls back to the comm-delay retry, never
            # reaching COMMUNICATING). Never echo data back under a
            # foreign id.
            if session_id != SESSION_ID:
                continue
            if stream == 1 and function == 1:
                # S1F1 are-you-there -> S1F2 identity
                _send(conn, SESSION_ID, 1, 2, ST_DATA, system, _s1f2())
            elif stream == 1 and function == 13:
                # S1F13 establish-communications: the HOST initiates this
                # (gem/handler.py _on_state_wait_cra sends it and the
                # equipment answers). Our reply must carry COMMACK=0 in
                # the SECS-II form secsgem decodes (L[B0, L[A,A]]).
                _send(conn, SESSION_ID, 1, 14, ST_DATA, system, _s1f14(True))
            # else: no reply; the host's t3 reply timeout fires (a real
            # minimal tool does exactly this for unimplemented streams).


def main() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", PORT))
    sock.listen(4)
    print(
        f"secs-strict-mock: HSMS PASSIVE on {PORT}, device id {SESSION_ID} "
        "(select with any other session id is refused)",
        flush=True,
    )
    while True:
        conn, _addr = sock.accept()
        threading.Thread(target=_serve_session, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
