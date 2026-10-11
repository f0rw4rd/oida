#!/usr/bin/env python3
"""
S7CommPlus Mock Server - Simulates Siemens S7-1200/1500 PLC for testing

Wraps s7commplus.S7CommPlusServer (V1) with deterministic DB values,
mirroring the MOCK_* patterns of snap7_server.py. Two profiles:

  locked (default) - advertises a SessionKey fingerprint + challenge in the
      CreateObject response (full identification attrs, like a locked
      S7-1200 FW 4.x), but no full session can complete: the client's
      SessionKey handshake is accepted, then the server drops the V3 frames
      that follow (no session_key configured). This is the live-PLC
      behavior of a protection-locked 1200/1500.
  open - plain V1 simple mode, no key advertisement. Identification attrs
      are minimal, but full sessions work: DB list/read/write.

Usage:
    python s7commplus_server.py

Environment variables:
    S7PP_PORT  - Server port (default: 102)
    S7PP_DB_COUNT - Number of data blocks to register (default: 3)
    S7PP_PROFILE - "locked" (default) or "open"
"""

import logging
import os
import signal
import struct
import sys
import types
import zlib

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("s7commplus-server")

try:
    from s7commplus.server import S7CommPlusServer
except ImportError as e:
    logger.error(f"s7commplus not installed or import error: {e}")
    logger.error("Run: pip install s7commplus==0.2.0")
    sys.exit(1)

# Deterministic mock data (same values in unit tests and the docker image).
MOCK_DB1_DATA = bytearray(b"OIDA-MOCK-S7PP-DB1-" + bytes(range(0x20, 0x60)))  # 16 + 64 = 80 bytes
MOCK_DB2_DATA = bytearray(b"OIDA-MOCK-S7PP-DB2-value\x00" * 4)  # 96 bytes
MOCK_DB3_DATA = bytearray(bytes((i * 7) & 0xFF for i in range(128)))

# Controller memory areas (I/Q/M). The stock library server maps
# access_area & 0xFFFF to a DataBlock number, and the client addresses
# areas by their native RID (I=80, Q=81, M=82, C=83, T=84, from
# s7commplus.protocol.Ids), so serving areas is just pseudo-DBs at those
# numbers. The EXPLORE handler must skip them (they are not DBs).
# 1024 bytes each so writes at realistic offsets land inside the store.
MOCK_AREA_DATA = {
    80: bytearray(b"OIDA-MOCK-INPUTS-" + bytes(range(0x00, 0x40))).ljust(1024, b"\x00"),  # I
    81: bytearray(b"OIDA-MOCK-OUTPUTS-" + bytes(range(0x40, 0x80))).ljust(1024, b"\x00"),  # Q
    82: bytearray(b"OIDA-MOCK-MARKERS-" + bytes(range(0x80, 0xC0))).ljust(1024, b"\x00"),  # M
    83: bytearray(bytes((i * 3) & 0xFF for i in range(64))).ljust(1024, b"\x00"),  # counters
    84: bytearray(bytes((i * 5) & 0xFF for i in range(64))).ljust(1024, b"\x00"),  # timers
}


# Full-form SessionKey fingerprint of a bundled family-01 (S7-1200) key
# (s7commplus.session_auth.keys._PUBLIC_KEYS). Advertising it makes the mock
# emit the same identification attributes a real V1-initial S7-1200 sends
# (attr 233 fingerprint, 303 challenge, 306 struct with 319 PAOM string).
MOCK_KEY_FINGERPRINT = "01:A95850575DF7B3DE"
# 20-byte challenge, same length a real PLC uses (attr 303).
MOCK_SESSION_CHALLENGE = bytes(range(0x51, 0x65))
# PAOM device string (attr 319 inside the 306 struct): module identifier,
# order code, and firmware — same shape a real S7-1200 sends.
MOCK_PAOM_STRING = "1;6ES7 215-1AG40-0XB0 ;V4.2"

# Root-EXPLORE XML metadata (FW V4.5+ behavior): firmware compresses the
# object-tree XML with zlib using Siemens preset dictionaries; the client
# scans the response for the zlib magic and supplies the dict by adler32.
# The mock streams a plain (no-dictionary) stream — magic 78 9C — which the
# same scanner accepts, keeping the fixture independent of the dict tables.
MOCK_EXPLORE_XML = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    "<Document>\n"
    "  <ConfigTool>\n"
    "    <Name>OIDA-MOCK-7PP</Name>\n"
    "  </ConfigTool>\n"
    "</Document>\n"
)


def _build_server_session_version_struct(self):
    """ServerSessionVersion Struct(314) with a fixed-UInt32 struct id.

    Overrides S7CommPlusServer._build_server_session_version_struct: the
    library's encoder writes the struct id as a VLQ (encode_uint32_vlq(314)),
    but the library's own decoder and the C# reference driver read a fixed
    big-endian UInt32 (codec.py "The leading struct id is a fixed UInt32").
    Real PLCs send the fixed form; emit it so clients parse attr 319.
    """
    from s7commplus.protocol import DataType
    from s7commplus.vlq import encode_uint32_vlq

    buf = bytearray()
    buf += bytes([0x00, DataType.STRUCT])
    buf += struct.pack(">I", 314)  # fixed UInt32 struct id (not VLQ)
    buf += encode_uint32_vlq(315)
    buf += bytes([0x00, DataType.UDINT])
    buf += encode_uint32_vlq(1)  # protocol version
    buf += encode_uint32_vlq(319)
    paom = MOCK_PAOM_STRING.encode("utf-8")
    buf += bytes([0x00, DataType.WSTRING])
    buf += encode_uint32_vlq(len(paom))
    buf += paom
    buf += bytes([0x00])  # struct terminator
    return bytes(buf)


S7CommPlusServer._build_server_session_version_struct = _build_server_session_version_struct

# Original EXPLORE handler, captured before the per-instance wrapper in
# build_server() shadows it on each server object.
_explore_original = S7CommPlusServer._handle_explore


def _root_explore_requests() -> tuple:
    from s7commplus.client import _build_explore_request
    from s7commplus.protocol import Ids

    return (b"", _build_explore_request(Ids.NATIVE_THE_PLC_PROGRAM_RID, []))


_ROOT_EXPLORE_REQUESTS = _root_explore_requests()


def _handle_explore_areas(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
    """EXPLORE wrapper that hides the area pseudo-DBs from the DB listing.

    The area pseudo-DBs (numbers 80-84) exist only so GET/SET_MULTI_VARIABLES
    can serve RID-addressed items through the stock access_area & 0xFFFF
    mapping; they are not data blocks and must not appear in --enumerate-dbs.

    A bare root EXPLORE (what a metadata client sends for explore_id=0)
    additionally carries the compressed XML blob a FW 4.5+ PLC returns, so
    the XML path can be exercised end to end. s7commplus < 0.2 sent it as an
    empty payload; 0.2 sends the PLC program RID with no attribute list.
    Explores that name attributes (DB listing) or other objects (CPU state)
    get the plain tree.
    """
    real = {n: db for n, db in self._data_blocks.items() if n not in MOCK_AREA_DATA}
    hidden = {n: db for n, db in self._data_blocks.items() if n in MOCK_AREA_DATA}
    self._data_blocks = real
    try:
        response = _explore_original(self, seq_num, session_id, request_data)
    finally:
        self._data_blocks.update(hidden)
    if request_data in _ROOT_EXPLORE_REQUESTS:
        response = response + zlib.compress(MOCK_EXPLORE_XML.encode("utf-8"))
    return response


def build_server(db_count: int = 3, profile: str = "locked") -> S7CommPlusServer:
    """Server with deterministic raw DBs.

    locked: advertises SessionKey attrs (identification) but refuses the
        post-handshake V3 session frames (no session_key on the server).
    open: simple mode — no key advertisement, full sessions work.
    """
    kwargs = {"protocol_version": 1}
    if profile == "locked":
        kwargs["public_key_fingerprint"] = MOCK_KEY_FINGERPRINT
        kwargs["session_challenge"] = MOCK_SESSION_CHALLENGE
    server = S7CommPlusServer(**kwargs)
    # register_raw_db keeps bytes stable and readable without named vars.
    server.register_raw_db(1, bytearray(MOCK_DB1_DATA))
    server.register_raw_db(2, bytearray(MOCK_DB2_DATA))
    server.register_raw_db(3, bytearray(MOCK_DB3_DATA))
    for extra in range(4, max(db_count, 4)):
        server.register_raw_db(extra, bytearray(b"\x00" * 128))
    # Controller areas (I/Q/M/C/T) as pseudo-DBs at their native RIDs, so
    # RID-addressed GET/SET_MULTI_VARIABLES items resolve without touching
    # the stock handlers (see MOCK_AREA_DATA).
    for rid, data in MOCK_AREA_DATA.items():
        server.register_raw_db(rid, bytearray(data))
    # Keep the area pseudo-DBs out of the EXPLORE DB listing.
    server._handle_explore = types.MethodType(_handle_explore_areas, server)
    return server


def main() -> int:
    port = int(os.environ.get("S7PP_PORT", "102"))
    db_count = int(os.environ.get("S7PP_DB_COUNT", "3"))
    profile = os.environ.get("S7PP_PROFILE", "locked")

    server = build_server(db_count, profile)
    server.start(host="0.0.0.0", port=port)
    logger.info(
        f"profile={profile} mock data: DB1 len={len(MOCK_DB1_DATA)} DB2 len={len(MOCK_DB2_DATA)}"
    )

    def shutdown(signum, frame):
        logger.info(f"signal {signum}, stopping")
        server.stop()
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    # Serve until killed; S7CommPlusServer handles clients in threads.
    try:
        signal.pause()
    except AttributeError:  # non-POSIX fallback
        while True:
            import time

            time.sleep(60)


if __name__ == "__main__":
    sys.exit(main())
