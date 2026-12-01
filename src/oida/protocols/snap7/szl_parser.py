#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
S7 SZL (System Status List) Parser

Parses binary SZL data into structured information.
"""

from typing import Dict, Any


class SZLParser:
    """Parse S7 SZL (System Status List) binary data into structured info"""

    @staticmethod
    def normalize(data: bytes) -> tuple:
        """Convert the python-snap7 3.x SZL byte layout to the classic one.

        Returns (data, is_wire_layout).

        The parsers expect the libsnap7 C layout: record_len (LE u16),
        record_count (LE u16), then the records. The pure-Python python-snap7
        3.x ``Client.read_szl`` instead returns an S7SZL whose header holds
        LengthDR = TOTAL accumulated length and NDR = 1, and whose Data starts
        with the wire LENTHDR (BE u16) and N_DR (BE u16), then the records,
        then zero padding to 16 KiB. That layout is detected as
        NDR == 1, LengthDR >= 4 and LENTHDR * N_DR + 4 <= LengthDR, and
        rewritten as [LENTHDR LE][N_DR LE][records] with the padding cut off.
        Anything else (the classic layout, hand-built data) is returned as is.
        """
        if len(data) < 8:
            return data, False
        length_dr = int.from_bytes(data[0:2], "little")
        ndr = int.from_bytes(data[2:4], "little")
        if ndr != 1 or length_dr < 4:
            return data, False
        lenthdr = int.from_bytes(data[4:6], "big")
        n_dr = int.from_bytes(data[6:8], "big")
        total = lenthdr * n_dr
        # A header declaring zero records over a non-empty payload is not
        # the wire layout (python-snap7's own server sends 0x001C that way,
        # header bytes zeroed): leave such data untouched, as before.
        if total == 0 and length_dr > 4:
            return data, False
        if total + 4 > length_dr:
            return data, False
        header = lenthdr.to_bytes(2, "little") + n_dr.to_bytes(2, "little")
        return header + bytes(data[8 : 8 + total]), True

    @staticmethod
    def parse(szl_id: int, index: int, data: bytes) -> Dict[str, Any]:
        """Route to appropriate parser based on SZL ID"""
        data, wire_layout = SZLParser.normalize(data)
        if szl_id == 0x0132 and wire_layout:
            # Records are wire-format (big-endian words, index word first).
            return SZLParser._parse_0x0132(data[4:], index, wire_words=True)
        parsers = {
            0x001C: SZLParser._parse_0x001c,
            0x0011: SZLParser._parse_0x0011,
            0x0132: SZLParser._parse_0x0132,
            0x00A0: SZLParser._parse_0x00a0,
        }
        parser = parsers.get(szl_id)
        if parser:
            return parser(data, index)
        result = {
            "raw": data.hex(),
            "parsed": False,
            # Named so the renderer prints it instead of skipping silently
            # (an unparsed section must be visibly unparsed, not empty).
            "no_parser": True,
        }
        return result

    @staticmethod
    def _parse_0x001c(data: bytes, index: int) -> Dict[str, Any]:
        """Parse module identification SZL (0x001C)

        SZL 0x001C contains comprehensive module identification in record format.
        Structure: Header (4 bytes) + Records
        - Header: record_len (2), partial_list_len (2)
        - Each record: index (2) + string/data (record_len-2)

        Common indices:
        - Index 1: Plant identification
        - Index 2: System name
        - Index 3: Module location
        - Index 4: Manufacturer
        - Index 5: Serial number
        - Index 6: Reserved
        - Index 7: Module type name (e.g., "S7 SoftPLC UA", "CPU 315-2 DP")
        - Index 9: Version info (may contain firmware version bytes)
        - Index 11: OEM info
        """
        result = {"szl_id": "0x001C", "index": index, "parsed": False}
        try:
            if len(data) < 4:
                return result

            # Parse header (little-endian)
            record_len = int.from_bytes(data[0:2], "little")
            partial_list_len = int.from_bytes(data[2:4], "little")
            result["record_len"] = record_len
            result["partial_list_len"] = partial_list_len

            # Guard against malformed SZL: a record must be at least 3 bytes
            # (2-byte index + ≥1 byte payload). record_len=0 from a hostile
            # or buggy PLC would otherwise infinite-loop on `offset +=
            # record_len` below (DoS).
            if record_len < 3:
                result["parsed"] = False
                result["error"] = f"invalid record_len={record_len}"
                return result

            # String length per record = record_len - 2 (for index)
            str_len = record_len - 2 if record_len > 2 else 32

            # Parse records starting at offset 4
            offset = 4
            records = {}
            while offset + record_len <= len(data):
                rec_index = int.from_bytes(data[offset : offset + 2], "big")  # Index is big-endian
                if rec_index == 0:
                    break  # End of records
                str_start = offset + 2
                str_end = min(str_start + str_len, len(data))
                raw_value = data[str_start:str_end]
                # Try to decode as string, keep raw for non-printable
                value = raw_value.decode("ascii", errors="ignore").strip("\x00 \t\r\n")
                if value:
                    records[rec_index] = value.strip()
                elif any(b != 0 for b in raw_value):
                    # Has non-zero data but not printable - store as hex
                    records[rec_index] = raw_value.hex()
                offset += record_len

            # Map known indices to named fields (with extra strip for safety)
            if 1 in records:
                result["plant_identification"] = str(records[1]).strip()
            if 2 in records:
                result["system_name"] = str(records[2]).strip()
            if 3 in records:
                result["module_location"] = str(records[3]).strip()
            if 4 in records:
                result["manufacturer"] = str(records[4]).strip()
            if 5 in records:
                result["serial_number"] = str(records[5]).strip()
            if 7 in records:
                result["module_type"] = str(records[7]).strip()
            if 9 in records:
                # Index 9 may contain version info
                result["version_info"] = str(records[9]).strip()
            if 11 in records:
                result["oem_info"] = str(records[11]).strip()

            result["records"] = records
            result["parsed"] = bool(records)

        except Exception as e:
            result["error"] = str(e)
            result["parsed"] = False
        return result

    @staticmethod
    def _parse_0x0011(data: bytes, index: int) -> Dict[str, Any]:
        """Parse CPU characteristics SZL (0x0011)

        SZL 0x0011 contains module identification data as variable-length records.
        Structure: Header (4 bytes) + Records
        - Header: record_len (2), partial_list_len (2)
        - Each record: index (2) + string data (record_len-2)

        Common indices:
        - Index 1: Module type name (e.g., "IE_CP", "OPC Server")
        - Index 6: Hardware order code (e.g., "6ES7 611-4SB00-0YB7")
        - Index 7: Serial number or additional info
        """
        result = {"szl_id": "0x0011", "index": index, "parsed": False}
        try:
            if len(data) < 4:
                return result

            # Parse header (little-endian)
            record_len = int.from_bytes(data[0:2], "little")
            partial_list_len = int.from_bytes(data[2:4], "little")
            result["record_len"] = record_len
            result["partial_list_len"] = partial_list_len

            # Guard against malformed SZL: see _parse_0x001c - record_len=0
            # would infinite-loop on the `offset += record_len` advance (DoS).
            if record_len < 3:
                result["parsed"] = False
                result["error"] = f"invalid record_len={record_len}"
                return result

            # SZL 0x0011 format: 2-byte index + 20-byte string + 6-byte metadata
            # The string field is fixed at 20 bytes, not record_len - 2
            str_len = 20

            # Parse records starting at offset 4
            offset = 4
            records = {}
            while offset + record_len <= len(data):
                rec_index = int.from_bytes(data[offset : offset + 2], "big")  # Index is big-endian
                if rec_index == 0:
                    break  # End of records
                str_start = offset + 2
                str_end = min(str_start + str_len, len(data))
                value = (
                    data[str_start:str_end].decode("ascii", errors="ignore").strip("\x00 \t\r\n")
                )
                if value:
                    records[rec_index] = value.strip()  # Extra strip for safety
                offset += record_len

            # Map known indices to named fields
            if 1 in records:
                result["module_name"] = records[1].strip()
            if 6 in records:
                result["order_code"] = records[6].strip()
            if 7 in records:
                result["serial_number"] = records[7].strip()

            result["records"] = records
            result["parsed"] = bool(records)

        except Exception as e:
            result["error"] = str(e)
            result["parsed"] = False
        return result

    @staticmethod
    def _parse_0x0132(data: bytes, index: int, wire_words: bool = False) -> Dict[str, Any]:
        """Parse protection level SZL (0x0132 index 4)

        wire_words=True means ``data`` is one wire record (index word, then
        five big-endian words), as handed over by parse() for the python-snap7
        3.x layout.
        """
        result: Dict[str, Any] = {"szl_id": "0x0132", "index": index}
        try:
            if index == 4 and len(data) >= 12:
                if wire_words:
                    words = [int.from_bytes(data[i : i + 2], "big") for i in range(2, 12, 2)]
                    (
                        result["sch_schal"],
                        result["sch_par"],
                        result["sch_rel"],
                        result["bart_sch"],
                        result["anl_sch"],
                    ) = words
                else:
                    result["sch_schal"] = data[2]
                    result["sch_par"] = data[4]
                    result["sch_rel"] = data[6]
                    result["bart_sch"] = data[8]
                    result["anl_sch"] = data[10]
                result["protection_level"] = max(
                    result["sch_schal"], result["sch_par"], result["sch_rel"]
                )
                # Only a populated response is a successful parse; a truncated /
                # empty / wrong-index 0x0132 must not be marked parsed=True with
                # no fields (matches sibling parsers using parsed = bool(records)).
                result["parsed"] = True
            else:
                result["parsed"] = False
        except Exception as e:
            result["error"] = str(e)
            result["parsed"] = False
        return result

    # Diagnostic entry: 20 bytes, big-endian where multi-byte (matches the
    # Wireshark s7comm dissector's s7comm_decode_ud_cpu_diagnostic_message).
    DIAG_RECORD_LEN = 20

    @staticmethod
    def _parse_0x00a0(data: bytes, index: int) -> Dict[str, Any]:
        """Parse the CPU diagnostic buffer SZL (0x00A0)

        Record layout (20 bytes per entry, from the Wireshark s7comm
        dissector, s7comm_decode_ud_cpu_diagnostic_message):
        - event_id (2, BE): event class + number; 0x8xxx/0x9xxx signal
          events are matched by event_id & 0xF0FF
        - priority_class (1)
        - ob_number (1)
        - dat_id (2, BE)
        - info1 (2, BE)
        - info2 (4, BE)
        - timestamp (8): BCD year/month/day/hour/min/sec + msec, day of
          week in the low nibble of the last byte
        """
        from oida.protocols.snap7.szl_event_names import (
            EVENT_ID_NAMES_FIXED,
            EVENT_ID_NAMES_SIGNAL,
        )

        result: Dict[str, Any] = {"szl_id": "0x00A0", "index": index, "parsed": False}
        try:
            if len(data) < 4:
                return result

            record_len = int.from_bytes(data[0:2], "little")
            partial_list_len = int.from_bytes(data[2:4], "little")
            result["record_len"] = record_len
            result["partial_list_len"] = partial_list_len

            if record_len < SZLParser.DIAG_RECORD_LEN:
                result["error"] = f"record_len={record_len} too short for a diagnostic entry"
                return result

            entries = []
            offset = 4
            while offset + SZLParser.DIAG_RECORD_LEN <= len(data):
                rec = data[offset : offset + SZLParser.DIAG_RECORD_LEN]
                entry: Dict[str, Any] = {}
                entry["event_id"] = int.from_bytes(rec[0:2], "big")
                event_id = entry["event_id"]
                # Wireshark semantics: 0x8xxx/0x9xxx are signal events keyed by
                # the masked ID; everything else is matched exactly.
                if 0x8000 <= event_id <= 0x9FFF:
                    name = EVENT_ID_NAMES_SIGNAL.get(event_id & 0xF0FF)
                else:
                    name = EVENT_ID_NAMES_FIXED.get(event_id)
                entry["event"] = name or f"EventID 0x{event_id:04X}"
                entry["priority_class"] = rec[2]
                entry["ob_number"] = rec[3]
                entry["dat_id"] = int.from_bytes(rec[4:6], "big")
                entry["info1"] = int.from_bytes(rec[6:8], "big")
                entry["info2"] = int.from_bytes(rec[8:12], "big")
                entry["timestamp"] = SZLParser._decode_diag_timestamp(rec[12:20])
                entries.append(entry)
                offset += record_len

            result["entries"] = entries
            result["entry_count"] = len(entries)
            result["parsed"] = bool(entries)

        except Exception as e:
            result["error"] = str(e)
            result["parsed"] = False
        return result

    @staticmethod
    def _decode_diag_timestamp(ts: bytes) -> str:
        """Decode the 8-byte diagnostic BCD timestamp to ISO-ish text.

        Layout: year2 month day hour min sec msec_hi(byte7[7:4]) and the
        day-of-week in byte7 low nibble, msec low digit in byte6. Wireshark
        applies the same nibble split (s7comm_add_timestamp_to_tree with
        has_ten_bytes=false); year<89 means 20xx, >=90 means 19xx.
        """
        if len(ts) < 8:
            return ""

        def bcd(b: int) -> int:
            return ((b >> 4) & 0x0F) * 10 + (b & 0x0F)

        year = bcd(ts[0])
        century = 20 if year < 89 else 19
        month = bcd(ts[1])
        day = bcd(ts[2])
        hour = bcd(ts[3])
        minute = bcd(ts[4])
        second = bcd(ts[5])
        msec = bcd(ts[6]) * 10 + ((ts[7] >> 4) & 0x0F)
        weekday = ts[7] & 0x0F
        return (
            f"{century:02d}{year:02d}-{month:02d}-{day:02d} "
            f"{hour:02d}:{minute:02d}:{second:02d}.{msec:03d} (wd {weekday})"
        )
