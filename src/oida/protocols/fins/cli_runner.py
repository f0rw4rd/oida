"""
Omron FINS NXC-style Connection Class

Provides the NXC-style callable ``fins`` class that auto-executes on
instantiation. Read-only PLC scan: CPU model/version (0501), run status
and mode (0601), and bounded memory-area reads (0101). No write path.
"""

import socket
from typing import Any, Dict, List, Optional

from oida.connection import NetworkConnection
from oida.protocols.fins.scanner import (
    FINSScanner,
    FinsEndCodeError,
    FinsError,
    FinsFramingError,
    FinsTimeoutError,
    resolve_area,
)


def _parse_word_spec(spec: str) -> Dict[str, Any]:
    """Parse AREA:ADDR[:COUNT] for --read-words."""
    parts = (spec or "").split(":")
    if len(parts) not in (2, 3):
        raise ValueError(f"Bad --read-words spec '{spec}' - expected AREA:ADDR[:COUNT]")
    area = resolve_area(parts[0])
    try:
        address = int(parts[1], 0)
        count = int(parts[2], 0) if len(parts) == 3 else 10
    except ValueError:
        raise ValueError(
            f"Bad --read-words spec '{spec}' - ADDR and COUNT must be integers"
        ) from None
    if not 0 <= address <= area["max"]:
        raise ValueError(f"Address {address} outside {parts[0].upper()} range (max {area['max']})")
    if count < 1:
        raise ValueError(f"Bad --read-words spec '{spec}' - COUNT must be >= 1")
    return {"area": parts[0].upper(), "code": area["word"], "address": address, "count": count}


def _parse_bit_spec(spec: str) -> Dict[str, Any]:
    """Parse AREA:ADDR:BIT[:COUNT] for --read-bits."""
    parts = (spec or "").split(":")
    if len(parts) not in (3, 4):
        raise ValueError(f"Bad --read-bits spec '{spec}' - expected AREA:ADDR:BIT[:COUNT]")
    area = resolve_area(parts[0], bit_access=True)
    try:
        address = int(parts[1], 0)
        bit = int(parts[2], 0)
        count = int(parts[3], 0) if len(parts) == 4 else 16
    except ValueError:
        raise ValueError(
            f"Bad --read-bits spec '{spec}' - ADDR, BIT and COUNT must be integers"
        ) from None
    if not 0 <= address <= area["max"]:
        raise ValueError(f"Address {address} outside {parts[0].upper()} range (max {area['max']})")
    if not 0 <= bit <= 15:
        raise ValueError(f"Bad --read-bits spec '{spec}' - BIT must be 0..15")
    if count < 1:
        raise ValueError(f"Bad --read-bits spec '{spec}' - COUNT must be >= 1")
    return {
        "area": parts[0].upper(),
        "code": area["bit"],
        "address": address,
        "bit": bit,
        "count": count,
    }


class fins(NetworkConnection):
    """Omron FINS PLC scanner (NXC-style, read-only)."""

    # True only after a real FINS response parsed - a silent UDP port or a
    # bare TCP connect must not report success.
    _fins_response_seen: bool = False

    def __init__(self, args: Any, db: Optional[Any], host: str):
        self.protocol_name = "FINS"
        self.default_port = 9600
        self.scanner: Optional[FINSScanner] = None
        self._fins_response_seen: bool = False
        super().__init__(args, db, host)

    def proto_flow(self):
        args = self.args
        port = int(getattr(args, "port", None) or self.default_port)
        timeout = float(getattr(args, "timeout", 5) or 5)
        transport = getattr(args, "transport", "udp") or "udp"

        # Spec parsing is local: bad specs fail before any network I/O.
        word_specs = None
        bit_specs = None
        try:
            if getattr(args, "read_words", None):
                word_specs = [_parse_word_spec(args.read_words)]
            if getattr(args, "read_bits", None):
                bit_specs = [_parse_bit_spec(args.read_bits)]
        except ValueError as e:
            # No network I/O happened: plain failure stamp, no connect line.
            self.results["success"] = False
            self.results["error"] = str(e)
            self.logger.fail(str(e))
            return

        self.logger.info(f"Connecting to {self.host}:{port}/{transport}")

        self.scanner = FINSScanner(self._convert_args_to_dict())
        self.scanner.configure(self.ip, port, timeout, transport)

        if not self.enum_host_info(word_specs, bit_specs):
            return

        self.print_host_info()

        if word_specs:
            self._display_read(self.results["data"]["word_reads"], is_bits=False)
        if bit_specs:
            self._display_read(self.results["data"]["bit_reads"], is_bits=True)

        self._analyze_security()

        self._document_gate()

    # ── stages ─────────────────────────────────────────────────────────────

    def create_conn_obj(self) -> bool:
        """The first 0501 controller-data exchange proves a FINS peer."""
        port = int(getattr(self.args, "port", None) or self.default_port)
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        try:
            self.scanner.connect()
            cpu = self.scanner.controller_data()
        except FinsTimeoutError as e:
            # Silent UDP is the normal dead-port case: never probe UDP.
            self.record_connect_failure("timeout", detail=str(e))
            return False
        except (socket.timeout, TimeoutError) as e:
            self.record_connect_failure("timeout", exc=e)
            return False
        except ConnectionRefusedError as e:
            self.record_connect_failure("refused", exc=e)
            return False
        except (ConnectionResetError, BrokenPipeError) as e:
            self.record_connect_failure("refused", exc=e, detail="connection reset")
            return False
        except OSError as e:
            # Remaining transport errors (ENETUNREACH, EHOSTUNREACH, ...)
            # map onto the shared vocabulary without a probe - a probe is a
            # second connect and this transport may be UDP.
            from oida.utils.protocol_helpers import classify_connection_failure

            self.record_connect_failure(classify_connection_failure(e), exc=e)
            return False
        except FinsFramingError as e:
            # Live peer, wrong protocol: not a connect failure.
            self.results["success"] = False
            self.results["error"] = str(e)
            self.logger.fail(str(e))
            return False
        except FinsEndCodeError as e:
            # The peer IS speaking FINS (end code came back) - report as a
            # finding, not a connect failure.
            self._fins_response_seen = True
            self.results["data"]["cpu"] = {}
            self.results["error"] = str(e)
            self.results["success"] = False
            self.logger.fail(str(e))
            return False
        except FinsError as e:
            self.results["success"] = False
            self.results["error"] = str(e)
            self.logger.fail(str(e))
            return False

        self._fins_response_seen = True
        self.results["data"]["cpu"] = cpu
        self.logger.success(f"Connected to Omron PLC at {self.host}:{port}")
        return True

    def enum_host_info(self, word_specs=None, bit_specs=None) -> bool:
        if not self.create_conn_obj():
            return False
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        data = self.results["data"]
        # 0601 status read; failure here is a finding, not a dead target.
        try:
            data["status"] = self.scanner.controller_status()
        except FinsError as e:
            self.logger.fail(f"Controller status read failed: {e}")
            data["status"] = {"error": str(e)}
        if word_specs:
            data["word_reads"] = [self._run_word_read(spec) for spec in word_specs]
        if bit_specs:
            data["bit_reads"] = [self._run_bit_read(spec) for spec in bit_specs]
        return True

    def _run_word_read(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        out = {"area": spec["area"], "address": spec["address"], "words": []}
        try:
            out["words"] = self.scanner.read_words(spec["code"], spec["address"], spec["count"])
        except FinsError as e:
            out["error"] = str(e)
            self.logger.fail(f"{spec['area']} word read failed: {e}")
            self._stamp_read_failure(out["error"])
        return out

    def _run_bit_read(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        out = {"area": spec["area"], "address": spec["address"], "bits": []}
        try:
            out["bits"] = self.scanner.read_bits(
                spec["code"], spec["address"], spec["bit"], spec["count"]
            )
        except FinsError as _e:
            out["error"] = str(_e)
            self.logger.fail(f"{spec['area']} bit read failed: {_e}")
            self._stamp_read_failure(out["error"])
        return out

    def _stamp_read_failure(self, msg: str) -> None:
        """A requested read that errored is a failed scan (not success=None -> True)."""
        self.results["success"] = False
        if not self.results.get("error"):
            self.results["error"] = msg

    def print_host_info(self):
        cpu = self.results["data"].get("cpu") or {}
        if cpu:
            self.logger.display(f"  Model:         {cpu.get('model', '')}")
            self.logger.display(f"  Version:       {cpu.get('version', '')}")
        status = self.results["data"].get("status") or {}
        if status:
            self.logger.display(f"  Run status:    {status.get('status', '')}")
            self.logger.display(f"  Mode:          {status.get('mode', '')}")
            if status.get("fatal_error_data"):
                self.logger.display(f"  Fatal error:   0x{status['fatal_error_data']:04X}")
            if status.get("non_fatal_error_data"):
                self.logger.display(f"  Non-fatal err: 0x{status['non_fatal_error_data']:04X}")

    def _display_read(self, reads: List[Dict[str, Any]], is_bits: bool):
        for r in reads:
            if "error" in r:
                continue
            where = f"{r['area']}{r['address']}"
            if is_bits:
                bits = r.get("bits") or []
                self.logger.display(f"  {where} bits:   {''.join('1' if b else '0' for b in bits)}")
            else:
                words = r.get("words") or []
                self.logger.display(f"  {where} words:  {' '.join(f'{w:04X}' for w in words)}")

    def _analyze_security(self):
        # FINS has no authentication at any layer: any network peer that can
        # reach the port can read (and on real units write) PLC memory.
        self.logger.security_finding(
            "No authentication",
            detail="FINS carries no authentication - CPU model, run status, "
            "and memory areas are readable by any network peer",
        )
        if getattr(self.args, "transport", "udp") == "udp":
            self.logger.security_finding(
                "No encryption (UDP)",
                detail="FINS/UDP is plaintext - commands and process data are "
                "cleartext on the wire",
            )
        else:
            self.logger.security_finding(
                "No encryption (TCP)",
                detail="FINS/TCP is plaintext - commands and process data are "
                "cleartext on the wire",
            )

    def _document_gate(self):
        """P1 false-positive guard: success requires a parsed FINS response."""
        if not self._fins_response_seen:
            self.results["success"] = False
            if not self.results.get("error"):
                self.results["error"] = "No FINS response received"

    def cleanup(self):
        if self.scanner is not None:
            try:
                self.scanner.close()
            except Exception as e:
                self.logger.debug(f"scanner cleanup failed: {e}")
