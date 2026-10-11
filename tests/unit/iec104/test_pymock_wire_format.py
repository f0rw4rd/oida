"""The pure-Python IEC 104 mock must speak spec IEC 60870-5-104 (no docker needed).

The mock packed its ASDU header as "<BBHHL" (a 4-byte IOA; the standard
IOA is 3 bytes) and unpacked received ASDUs the same way from a 9-byte
slice, so every spec General Interrogation raised struct.error and the
handler dropped the connection. It also sent no ACT_CON, no spec ACT_TERM
and shared one N(S)/N(R) pair across all connections. The integration
tests only checked that a scan "connected", so nothing noticed.

The handler is driven here over a socketpair, as a real client would.
"""

import asyncio
import importlib.util
import socket
import struct
from pathlib import Path

import pytest

MOCK = Path(__file__).resolve().parents[3] / "docker/mocks/services/iec104/mock/iec104_server.py"

STARTDT_ACT = bytes.fromhex("680407000000")
CUSTOM_TYPES = {200, 201, 210, 220}


@pytest.fixture(scope="module")
def mock():
    spec = importlib.util.spec_from_file_location("oida_iec104_pymock", MOCK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _asdu(type_id, cot, ca, ioa, element, originator=0):
    """Spec ASDU: TypeID, VSQ, COT, originator, CA (2 LE), IOA (3 LE), element."""
    return (
        bytes([type_id, 1, cot, originator])
        + struct.pack("<H", ca)
        + ioa.to_bytes(3, "little")
        + element
    )


def _i_frame(asdu, ns, nr):
    return struct.pack("<BBHH", 0x68, 4 + len(asdu), ns << 1, nr << 1) + asdu


def _s_frame(nr):
    return struct.pack("<BBHH", 0x68, 4, 0x01, nr << 1)


def _parse(apdu):
    """Return (kind, ns, nr, asdu fields or None) for one APDU."""
    assert apdu[0] == 0x68 and apdu[1] == len(apdu) - 2
    c1, c2 = struct.unpack("<HH", apdu[2:6])
    if c1 & 1 == 0:
        a = apdu[6:]
        fields = {
            "type_id": a[0],
            "vsq": a[1],
            "cot": a[2] & 0x3F,
            "negative": bool(a[2] & 0x40),
            "originator": a[3],
            "ca": struct.unpack("<H", a[4:6])[0],
            "ioa": int.from_bytes(a[6:9], "little"),
            "element": a[9:],
        }
        return "I", c1 >> 1, c2 >> 1, fields
    if c1 & 3 == 1:
        return "S", None, c2 >> 1, None
    return "U", apdu[2], None, None


async def _read_apdu(reader):
    header = await reader.readexactly(2)
    return header + await reader.readexactly(header[1])


async def _connect(server):
    a, b = socket.socketpair()
    s_reader, s_writer = await asyncio.open_connection(sock=b)
    handler = asyncio.ensure_future(server.handle_client(s_reader, s_writer))
    reader, writer = await asyncio.open_connection(sock=a)
    return reader, writer, handler


async def _interrogate(server, ca=1, qoi=20, originator=3):
    """STARTDT, then a GI; ack like a w=8 master. Returns the I-frames received."""
    reader, writer, handler = await _connect(server)
    writer.write(STARTDT_ACT)
    assert _parse(await _read_apdu(reader))[:2] == ("U", 0x0B)  # STARTDT con

    writer.write(_i_frame(_asdu(100, 6, ca, 0, bytes([qoi]), originator), 0, 0))
    frames = []
    while True:
        kind, ns, nr, f = _parse(await _read_apdu(reader))
        assert kind == "I", f"unexpected {kind} frame during interrogation"
        frames.append((ns, nr, f))
        if len(frames) % 8 == 0:
            writer.write(_s_frame(ns + 1))
        if f["type_id"] == 100 and f["cot"] == 10:
            break
    writer.close()
    await handler
    return frames


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, 30))


def test_asdu_header_is_spec_layout(mock):
    raw = mock.IEC104ASDU.create_asdu(13, 20, 0x0201, 0x030405, b"\xaa", originator=7)
    # TypeID VSQ COT OA CA(lo,hi) IOA(3 bytes LE) element
    assert raw == bytes.fromhex("0d0114070102050403aa")
    hdr = mock.IEC104ASDU.parse_header(raw)
    assert (hdr["type_id"], hdr["cause"], hdr["originator"]) == (13, 20, 7)
    assert (hdr["common_addr"], hdr["ioa"]) == (0x0201, 0x030405)


def test_apci_layouts(mock):
    assert mock.IEC104Frame.create_i_frame(b"\x00" * 10, 5, 9) == bytes.fromhex(
        "680e0a001200" + "00" * 10
    )
    assert mock.IEC104Frame.create_s_frame(9) == bytes.fromhex("680401001200")
    assert mock.IEC104Frame.create_u_frame(0x0B) == bytes.fromhex("68040b000000")


def test_general_interrogation_answers_actcon_data_actterm(mock):
    server = mock.MockIEC104Server()
    frames = _run(_interrogate(server))

    actcon, data, actterm = frames[0][2], frames[1:-1], frames[-1][2]
    assert (actcon["type_id"], actcon["cot"], actcon["negative"]) == (100, 7, False)
    assert (actcon["ca"], actcon["ioa"], actcon["element"], actcon["originator"]) == (
        1,
        0,
        b"\x14",
        3,
    )
    assert (actterm["type_id"], actterm["cot"], actterm["ioa"], actterm["element"]) == (
        100,
        10,
        0,
        b"\x14",
    )

    # Every point of the mock arrives, interrogated by station, with a 3-byte IOA
    # (an M_SP_NA_1 ASDU is 6 header + 3 IOA + 1 SIQ octets).
    assert {f["ioa"] for _, _, f in data} == set(server.data_points)
    assert all(f["cot"] == 20 and f["ca"] == 1 for _, _, f in data)
    sp = next(f for _, _, f in data if f["type_id"] == 1)
    assert len(sp["element"]) == 1
    custom = {f["ioa"]: f["type_id"] for _, _, f in data if f["type_id"] >= 128}
    assert set(custom) == set(range(1000, 1020))
    assert set(custom.values()) == CUSTOM_TYPES

    # N(S) counts up from 0 on this connection; N(R) acknowledges the one GI.
    assert [ns for ns, _, _ in frames] == list(range(len(frames)))
    assert {nr for _, nr, _ in frames} == {1}


def test_sequence_numbers_are_per_connection(mock):
    server = mock.MockIEC104Server()

    async def both():
        return await asyncio.gather(_interrogate(server), _interrogate(server))

    for frames in _run(both()):
        assert [ns for ns, _, _ in frames] == list(range(len(frames)))
    # A later connection starts from 0 again too.
    assert _run(_interrogate(server))[0][0] == 0


def test_unsupported_command_is_mirrored_unknown_type(mock):
    server = mock.MockIEC104Server()

    async def counter_interrogation():
        reader, writer, handler = await _connect(server)
        writer.write(STARTDT_ACT)
        await _read_apdu(reader)
        writer.write(_i_frame(_asdu(101, 6, 1, 0, b"\x05"), 0, 0))
        reply = _parse(await _read_apdu(reader))
        writer.close()
        await handler
        return reply

    kind, ns, nr, f = _run(counter_interrogation())
    assert (kind, ns, nr) == ("I", 0, 1)
    assert (f["type_id"], f["cot"], f["negative"], f["element"]) == (101, 44, True, b"\x05")
