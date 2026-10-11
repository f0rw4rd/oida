#!/usr/bin/env python3
"""
Mock IEC 104 Server for testing OIDA IEC 104 scanner

Speaks IEC 60870-5-104 with the standard parameter set: 2-byte cause of
transmission (cause + originator address), 2-byte common address, 3-byte
information object address, k=12 / w=8 flow control. Sequence numbers are
kept per connection.

Listens on IEC104_HOST:IEC104_PORT (default 0.0.0.0:2404).
"""

import asyncio
import logging
import os
import struct
import time
from typing import Dict, Optional, Set

logging.basicConfig(level=logging.INFO)
log = logging.getLogger(__name__)

SEQ_MOD = 32768  # 15-bit sequence numbers
K_WINDOW = 12  # max unacknowledged I-frames this station may send
W_WINDOW = 8  # acknowledge at the latest after w received I-frames
T1_TIMEOUT = 15.0  # seconds to wait for an acknowledgement of sent I-frames
MAX_APDU_LENGTH = 253  # APCI length octet: 4 control octets + up to 249 ASDU octets
STATION_COMMON_ADDRESS = 1  # answers a broadcast (0xFFFF) with this address


class IEC104Frame:
    """IEC 60870-5-104 frame structure"""

    # APCI (Application Protocol Control Information)
    START_BYTE = 0x68

    # U-format control octet 1 values
    STARTDT_ACT = 0x07
    STARTDT_CON = 0x0B
    STOPDT_ACT = 0x13
    STOPDT_CON = 0x23
    TESTFR_ACT = 0x43
    TESTFR_CON = 0x83

    # ASDU Types - Standard
    M_SP_NA_1 = 1  # Single-point information
    M_DP_NA_1 = 3  # Double-point information
    M_ME_NA_1 = 9  # Measured value, normalized value
    M_ME_NB_1 = 11  # Measured value, scaled value
    M_ME_NC_1 = 13  # Measured value, short floating point
    C_IC_NA_1 = 100  # Interrogation command

    # Custom/Vendor-Specific Type IDs (128-255)
    # These are used to test custom type detection
    CUSTOM_VENDOR_1 = 200  # Vendor-specific measurement
    CUSTOM_VENDOR_2 = 201  # Vendor-specific status
    CUSTOM_VENDOR_3 = 210  # Vendor-specific control feedback
    CUSTOM_VENDOR_4 = 220  # Vendor-specific diagnostic

    @staticmethod
    def create_i_frame(asdu_data: bytes, send_seq: int, recv_seq: int) -> bytes:
        """Create I-format frame: control octets carry N(S) << 1 and N(R) << 1."""
        apci_len = len(asdu_data) + 4
        if apci_len > MAX_APDU_LENGTH:
            raise ValueError(f"ASDU too long for one APDU: {len(asdu_data)} octets")
        apci = struct.pack(
            "<BBHH",
            IEC104Frame.START_BYTE,
            apci_len,
            (send_seq % SEQ_MOD) << 1,
            (recv_seq % SEQ_MOD) << 1,
        )
        return apci + asdu_data

    @staticmethod
    def create_s_frame(recv_seq: int) -> bytes:
        """Create S-format frame (supervisory): 0x01 0x00 then N(R) << 1."""
        return struct.pack("<BBHH", IEC104Frame.START_BYTE, 4, 0x01, (recv_seq % SEQ_MOD) << 1)

    @staticmethod
    def create_u_frame(function: int) -> bytes:
        """Create U-format frame (unnumbered): function octet then three zero octets."""
        return struct.pack("<BBBBH", IEC104Frame.START_BYTE, 4, function, 0, 0)


class IEC104ASDU:
    """IEC 60870-5-104 ASDU (Application Service Data Unit)"""

    # TypeID(1) VSQ(1) COT(1) originator(1) CommonAddr(2), then IOA(3)
    HEADER_FORMAT = "<BBBBH"
    HEADER_LEN = 6
    IOA_LEN = 3

    COT_PERIODIC = 1
    COT_ACTIVATION = 6
    COT_ACTIVATION_CON = 7
    COT_ACTIVATION_TERM = 10
    COT_INTERROGATED_BY_STATION = 20
    COT_UNKNOWN_TYPE = 44
    COT_UNKNOWN_CAUSE = 45
    COT_NEGATIVE = 0x40  # P/N bit of the cause octet
    COT_TEST = 0x80  # T bit of the cause octet

    @staticmethod
    def create_asdu(
        type_id: int,
        cause: int,
        common_addr: int,
        ioa: int,
        data: bytes,
        originator: int = 0,
    ) -> bytes:
        """Create a single-object ASDU (VSQ = 1) with a 3-byte little-endian IOA."""
        vsq = 0x01  # Single information object
        header = struct.pack(
            IEC104ASDU.HEADER_FORMAT, type_id, vsq, cause & 0xFF, originator & 0xFF, common_addr
        )
        return header + (ioa & 0xFFFFFF).to_bytes(IEC104ASDU.IOA_LEN, "little") + data

    @staticmethod
    def parse_header(asdu: bytes) -> Optional[Dict[str, int]]:
        """Parse the data unit identifier and the first IOA, or None if too short."""
        if len(asdu) < IEC104ASDU.HEADER_LEN + IEC104ASDU.IOA_LEN:
            return None
        type_id, vsq, cot, originator, common_addr = struct.unpack(
            IEC104ASDU.HEADER_FORMAT, asdu[: IEC104ASDU.HEADER_LEN]
        )
        ioa = int.from_bytes(asdu[IEC104ASDU.HEADER_LEN : IEC104ASDU.HEADER_LEN + 3], "little")
        return {
            "type_id": type_id,
            "vsq": vsq,
            "cause": cot & 0x3F,
            "negative": bool(cot & IEC104ASDU.COT_NEGATIVE),
            "test": bool(cot & IEC104ASDU.COT_TEST),
            "originator": originator,
            "common_addr": common_addr,
            "ioa": ioa,
        }

    @staticmethod
    def create_single_point(value: bool, quality: int = 0x00) -> bytes:
        """Create SIQ: SPI in bit 0, quality flags (BL/SB/NT/IV) in bits 4-7."""
        return struct.pack("<B", (quality & 0xF0) | (1 if value else 0))

    @staticmethod
    def create_double_point(value: int, quality: int = 0x00) -> bytes:
        """Create DIQ: DPI in bits 0-1, quality flags (BL/SB/NT/IV) in bits 4-7."""
        return struct.pack("<B", (quality & 0xF0) | (value & 0x03))

    @staticmethod
    def create_measured_value_float(value: float, quality: int = 0x00) -> bytes:
        """Create measured value (short floating point)"""
        return struct.pack("<fB", value, quality)

    @staticmethod
    def create_measured_value_scaled(value: int, quality: int = 0x00) -> bytes:
        """Create measured value (scaled)"""
        return struct.pack("<hB", value, quality)


class IEC104Connection:
    """Per-connection link state: sequence numbers, STARTDT and flow control."""

    def __init__(self, writer):
        self.writer = writer
        self.send_seq = 0  # N(S) of the next I-frame we send
        self.recv_seq = 0  # N(R): next N(S) expected from the peer
        self.peer_ack = 0  # highest N(R) the peer has acknowledged
        self.unacked_received = 0  # I-frames received but not yet acknowledged
        self.started = False  # STARTDT active
        self.closed = False
        self.ack_event = asyncio.Event()
        self.send_lock = asyncio.Lock()
        self.interrogation_task: Optional[asyncio.Task] = None
        self.tasks: Set[asyncio.Task] = set()

    def spawn(self, coro) -> asyncio.Task:
        """Run a reply off the read loop, so S-frames keep opening the k window."""
        task = asyncio.ensure_future(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    def outstanding(self) -> int:
        return (self.send_seq - self.peer_ack) % SEQ_MOD

    def acknowledge(self, nr: int) -> bool:
        """Record an N(R) from the peer; False if it acknowledges unsent frames."""
        if (nr - self.peer_ack) % SEQ_MOD > self.outstanding():
            return False
        self.peer_ack = nr
        self.ack_event.set()
        return True

    async def send_i_frame(self, asdu: bytes):
        """Send an I-frame, waiting while k frames are unacknowledged.

        Raises asyncio.TimeoutError when no acknowledgement arrives within t1;
        the caller closes the connection, as the standard requires.
        """
        async with self.send_lock:
            while self.outstanding() >= K_WINDOW and not self.closed:
                self.ack_event.clear()
                await asyncio.wait_for(self.ack_event.wait(), T1_TIMEOUT)
            if self.closed:
                raise ConnectionError("connection closed")
            frame = IEC104Frame.create_i_frame(asdu, self.send_seq, self.recv_seq)
            self.send_seq = (self.send_seq + 1) % SEQ_MOD
            self.unacked_received = 0  # this frame's N(R) acknowledges all received
            self.writer.write(frame)
            await self.writer.drain()

    async def send_i_frames(self, asdus):
        """Send ASDUs in order; close the link on t1 expiry or a dead socket."""
        try:
            for asdu in asdus:
                await self.send_i_frame(asdu)
        except asyncio.TimeoutError:
            log.warning("t1 expired waiting for acknowledgement, closing connection")
            self.writer.close()
        except ConnectionError:
            pass

    async def send_raw(self, frame: bytes):
        self.writer.write(frame)
        await self.writer.drain()


class MockIEC104Server:
    """Mock IEC 104 server implementation"""

    def __init__(self, host="0.0.0.0", port=2404):
        self.host = host
        self.port = port
        self.clients = []
        self.data_points = self._create_mock_data_points()

    def _create_mock_data_points(self) -> Dict[int, Dict]:
        """Create mock industrial data points"""
        points = {}

        # Digital inputs (IOA 1-20)
        for i in range(1, 21):
            points[i] = {
                "type": "digital",
                "value": i % 2 == 0,  # Alternating pattern
                "description": f"Digital Input {i}",
            }

        # Analog measurements (IOA 21-50)
        for i in range(21, 51):
            points[i] = {
                "type": "analog",
                "value": 100.0 + i * 10.0,
                "description": f"Analog Measurement {i}",
            }

        # Status points (IOA 51-70)
        for i in range(51, 71):
            points[i] = {
                "type": "status",
                "value": i % 3,  # 0, 1, 2 states
                "description": f"Status Point {i}",
            }

        # Scaled values (IOA 71-100)
        for i in range(71, 101):
            points[i] = {"type": "scaled", "value": i * 100, "description": f"Scaled Value {i}"}

        # Custom/Vendor-Specific data points (IOA 1000-1019)
        # These use non-standard Type IDs to test custom type detection
        for i in range(1000, 1005):
            points[i] = {
                "type": "custom_vendor_1",
                "type_id": IEC104Frame.CUSTOM_VENDOR_1,  # Type 200
                "value": i * 10 + 0.5,
                "description": f"Vendor Measurement {i}",
            }

        for i in range(1005, 1010):
            points[i] = {
                "type": "custom_vendor_2",
                "type_id": IEC104Frame.CUSTOM_VENDOR_2,  # Type 201
                "value": i % 4,  # 0-3 status values
                "description": f"Vendor Status {i}",
            }

        for i in range(1010, 1015):
            points[i] = {
                "type": "custom_vendor_3",
                "type_id": IEC104Frame.CUSTOM_VENDOR_3,  # Type 210
                "value": 100 + i,
                "description": f"Vendor Control FB {i}",
            }

        for i in range(1015, 1020):
            points[i] = {
                "type": "custom_vendor_4",
                "type_id": IEC104Frame.CUSTOM_VENDOR_4,  # Type 220
                "value": bytes([0xDE, 0xAD, 0xBE, 0xEF, i & 0xFF]),
                "description": f"Vendor Diagnostic {i}",
            }

        return points

    def _simulate_data_changes(self):
        """Simulate realistic data changes"""
        import random
        import math

        current_time = time.time()

        # Update analog values with sine wave + noise
        for ioa in range(21, 51):
            base_value = 100.0 + ioa * 10.0
            sine_component = 50.0 * math.sin(current_time * 0.1 + ioa * 0.1)
            noise = random.uniform(-5.0, 5.0)
            self.data_points[ioa]["value"] = base_value + sine_component + noise

        # Randomly toggle some digital inputs
        for ioa in range(1, 21):
            if random.random() < 0.1:  # 10% chance to toggle
                self.data_points[ioa]["value"] = not self.data_points[ioa]["value"]

        # Update scaled values
        for ioa in range(71, 101):
            self.data_points[ioa]["value"] = ioa * 100 + random.randint(-50, 50)

    def _encode_point(self, point: Dict):
        """Return (type_id, information element bytes) for a data point, or None."""
        kind = point["type"]
        if kind == "digital":
            return IEC104Frame.M_SP_NA_1, IEC104ASDU.create_single_point(point["value"])
        if kind == "analog":
            return IEC104Frame.M_ME_NC_1, IEC104ASDU.create_measured_value_float(point["value"])
        if kind == "status":
            return IEC104Frame.M_DP_NA_1, IEC104ASDU.create_double_point(int(point["value"]))
        if kind == "scaled":
            return IEC104Frame.M_ME_NB_1, IEC104ASDU.create_measured_value_scaled(
                int(point["value"])
            )
        if kind.startswith("custom_vendor"):
            type_id = point.get("type_id", 200)
            value = point["value"]
            if isinstance(value, bytes):
                return type_id, value
            if isinstance(value, float):
                return type_id, struct.pack("<fB", value, 0x00)
            return type_id, struct.pack("<hB", int(value), 0x00)
        return None

    async def handle_client(self, reader, writer):
        """Handle individual client connection"""
        client_addr = writer.get_extra_info("peername")
        log.info(f"IEC 104 client connected from {client_addr}")

        conn = IEC104Connection(writer)
        self.clients.append(writer)

        try:
            while True:
                try:
                    header = await reader.readexactly(2)
                except asyncio.IncompleteReadError:
                    break

                start_byte, length = header[0], header[1]
                if start_byte != IEC104Frame.START_BYTE or not 4 <= length <= MAX_APDU_LENGTH:
                    # Framing error: the stream cannot be resynchronised, close it.
                    log.warning(f"Invalid APCI from {client_addr}: {header.hex()}")
                    break

                try:
                    body = await reader.readexactly(length)
                except asyncio.IncompleteReadError:
                    break

                if not await self._process_frame(header + body, conn):
                    break

        except Exception as e:
            log.error(f"Error handling client {client_addr}: {e}")
        finally:
            conn.closed = True
            conn.ack_event.set()
            for task in list(conn.tasks):
                task.cancel()
            if writer in self.clients:
                self.clients.remove(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            log.info(f"IEC 104 client {client_addr} disconnected")

    async def _process_frame(self, frame_data: bytes, conn: IEC104Connection) -> bool:
        """Process one received APDU. Returns False when the link must be closed."""
        ctrl = frame_data[2:6]

        if ctrl[0] & 0x01 == 0:  # I-frame
            ns = struct.unpack("<H", ctrl[0:2])[0] >> 1
            nr = struct.unpack("<H", ctrl[2:4])[0] >> 1
            if ns != conn.recv_seq:
                log.warning(f"Sequence error: N(S)={ns}, expected {conn.recv_seq}")
                return False
            if not conn.acknowledge(nr):
                log.warning(f"Invalid N(R)={nr} (sent up to {conn.send_seq})")
                return False
            conn.recv_seq = (conn.recv_seq + 1) % SEQ_MOD
            conn.unacked_received += 1
            if conn.started:
                # Every handled ASDU gets an I-frame reply whose N(R) acknowledges it.
                self._handle_i_frame(frame_data[6:], conn)
            else:
                # I-frames before STARTDT are not processed; acknowledge them.
                await conn.send_raw(IEC104Frame.create_s_frame(conn.recv_seq))
                conn.unacked_received = 0

        elif ctrl[0] & 0x03 == 0x01:  # S-frame
            nr = struct.unpack("<H", ctrl[2:4])[0] >> 1
            if not conn.acknowledge(nr):
                log.warning(f"Invalid N(R)={nr} (sent up to {conn.send_seq})")
                return False

        else:  # U-frame
            await self._handle_u_frame(ctrl[0], conn)

        return True

    async def _handle_u_frame(self, ctrl: int, conn: IEC104Connection):
        """Handle U-format frames (connection control)"""
        if ctrl == IEC104Frame.STARTDT_ACT:
            conn.started = True
            await conn.send_raw(IEC104Frame.create_u_frame(IEC104Frame.STARTDT_CON))
            log.info("IEC 104 connection activated")

        elif ctrl == IEC104Frame.STOPDT_ACT:
            conn.started = False
            await conn.send_raw(IEC104Frame.create_u_frame(IEC104Frame.STOPDT_CON))
            log.info("IEC 104 connection deactivated")

        elif ctrl == IEC104Frame.TESTFR_ACT:
            await conn.send_raw(IEC104Frame.create_u_frame(IEC104Frame.TESTFR_CON))

    def _handle_i_frame(self, asdu_data: bytes, conn: IEC104Connection):
        """Handle I-format frames (data transmission); replies run as tasks."""
        hdr = IEC104ASDU.parse_header(asdu_data)
        if hdr is None:
            # Too short to mirror: acknowledge it with the next reply or S-frame.
            conn.spawn(conn.send_raw(IEC104Frame.create_s_frame(conn.recv_seq)))
            return

        log.debug(
            f"Received ASDU: Type={hdr['type_id']}, Cause={hdr['cause']}, "
            f"CA={hdr['common_addr']}, IOA={hdr['ioa']}"
        )

        if hdr["type_id"] == IEC104Frame.C_IC_NA_1:
            if hdr["cause"] != IEC104ASDU.COT_ACTIVATION:
                self._send_mirror(
                    conn, asdu_data, IEC104ASDU.COT_UNKNOWN_CAUSE | IEC104ASDU.COT_NEGATIVE
                )
                return
            if conn.interrogation_task is not None and not conn.interrogation_task.done():
                # One interrogation at a time: refuse the overlapping request.
                self._send_mirror(
                    conn, asdu_data, IEC104ASDU.COT_ACTIVATION_CON | IEC104ASDU.COT_NEGATIVE
                )
                return
            qoi = asdu_data[9] if len(asdu_data) > 9 else IEC104ASDU.COT_INTERROGATED_BY_STATION
            common_addr = hdr["common_addr"]
            if common_addr == 0xFFFF:
                common_addr = STATION_COMMON_ADDRESS
            conn.interrogation_task = conn.spawn(
                self._send_general_interrogation_response(conn, common_addr, qoi, hdr["originator"])
            )
        else:
            # The mock implements no other command (no counters, clock sync,
            # read or control): mirror it with "unknown type identification".
            self._send_mirror(
                conn, asdu_data, IEC104ASDU.COT_UNKNOWN_TYPE | IEC104ASDU.COT_NEGATIVE
            )

    def _send_mirror(self, conn: IEC104Connection, asdu_data: bytes, cot: int):
        """Send the received ASDU back with a replaced cause of transmission."""
        mirrored = bytes(asdu_data[:2]) + bytes([cot]) + bytes(asdu_data[3:])
        conn.spawn(conn.send_i_frames([mirrored]))

    async def _send_general_interrogation_response(
        self, conn: IEC104Connection, common_addr: int, qoi: int, originator: int
    ):
        """Send ACT_CON, the interrogated data points, then ACT_TERM."""
        log.info("Sending general interrogation response")

        def command(cause: int) -> bytes:
            return IEC104ASDU.create_asdu(
                IEC104Frame.C_IC_NA_1, cause, common_addr, 0, bytes([qoi]), originator
            )

        # Points answer with cause "interrogated by station/group n" (20-36).
        data_cause = qoi if 20 <= qoi <= 36 else IEC104ASDU.COT_INTERROGATED_BY_STATION

        self._simulate_data_changes()

        sent = 0
        try:
            await conn.send_i_frame(command(IEC104ASDU.COT_ACTIVATION_CON))
            for ioa, point in self.data_points.items():
                if not conn.started:
                    return
                encoded = self._encode_point(point)
                if encoded is None:
                    continue
                type_id, data = encoded
                await conn.send_i_frame(
                    IEC104ASDU.create_asdu(type_id, data_cause, common_addr, ioa, data, originator)
                )
                sent += 1

                # Small delay to avoid overwhelming client
                await asyncio.sleep(0.01)

            await conn.send_i_frame(command(IEC104ASDU.COT_ACTIVATION_TERM))
        except asyncio.TimeoutError:
            log.warning("t1 expired waiting for acknowledgement, closing connection")
            conn.writer.close()
            return
        except ConnectionError:
            return

        custom_count = sum(1 for p in self.data_points.values() if p["type"].startswith("custom"))
        log.info(
            f"General interrogation complete - sent {sent} data points ({custom_count} custom types)"
        )

    async def start_server(self):
        """Start the IEC 104 server"""
        server = await asyncio.start_server(self.handle_client, self.host, self.port)

        log.info(f"Mock IEC 104 server started on {self.host}:{self.port}")
        log.info(f"Serving {len(self.data_points)} mock data points")

        async with server:
            await server.serve_forever()


async def main():
    """Start the mock IEC 104 server"""
    server = MockIEC104Server(
        host=os.environ.get("IEC104_HOST", "0.0.0.0"),
        port=int(os.environ.get("IEC104_PORT", "2404")),
    )
    await server.start_server()


if __name__ == "__main__":
    asyncio.run(main())
