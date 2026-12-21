"""
Mitsubishi MC/MELSEC NXC-style Connection Class

Provides the NXC-style callable ``mc`` class that auto-executes on
instantiation. Read-only by default: CPU identity (read_cputype) plus
optional device reads. Remote operations (run/stop/pause/reset/
latchclear/lock/unlock) are state-change actions on a real PLC and run
only behind --confirm.
"""

from typing import Any, Dict, List, Optional

from oida.connection import NetworkConnection
from oida.protocols.mc.scanner import MCScanner, McConnectError, McError

# 0xC201: the port is locked by a remote password; 0xC200/0xC810/0xC815:
# the remote password was wrong. Only a PLC that has one configured answers
# with these.
_END_CODE_REMOTE_LOCKED = "0xC201"
_REMOTE_PASSWORD_END_CODES = frozenset({"0xC200", "0xC810", "0xC815", _END_CODE_REMOTE_LOCKED})


def _parse_device_count(spec: str, default: int) -> Dict[str, Any]:
    """Parse DEV[:COUNT] for --read-words/--read-bits."""
    parts = (spec or "").split(":")
    if len(parts) > 2:
        raise ValueError(f"Bad device spec '{spec}' - expected DEV[:COUNT]")
    device = parts[0].strip()
    if not device:
        raise ValueError(f"Bad device spec '{spec}' - empty device")
    try:
        count = int(parts[1], 0) if len(parts) == 2 else default
    except ValueError:
        raise ValueError(f"Bad device spec '{spec}' - COUNT must be an integer") from None
    if count < 1:
        raise ValueError(f"Bad device spec '{spec}' - COUNT must be >= 1")
    return {"device": device, "count": count}


class mc(NetworkConnection):
    """Mitsubishi MC/MELSEC scanner (NXC-style; remote ops confirm-gated)."""

    # True only after a real MC response (read_cputype) parsed - a bare TCP
    # connect to any server must not report success.
    _mc_response_seen: bool = False

    def __init__(self, args: Any, db: Optional[Any], host: str):
        self.protocol_name = "MC"
        self.default_port = 5007
        self.scanner: Optional[MCScanner] = None
        self._mc_response_seen: bool = False
        super().__init__(args, db, host)

    def proto_flow(self):
        args = self.args
        port = int(getattr(args, "port", None) or self.default_port)
        timeout = float(getattr(args, "timeout", 5) or 5)
        plctype = getattr(args, "plc_type", "Q") or "Q"

        # Spec parsing is local: bad specs fail before any network I/O.
        word_spec = None
        bit_spec = None
        try:
            if getattr(args, "read_words", None):
                word_spec = _parse_device_count(args.read_words, 10)
            if getattr(args, "read_bits", None):
                bit_spec = _parse_device_count(args.read_bits, 16)
        except ValueError as e:
            # No network I/O happened: plain failure stamp, no connect line.
            self.results["success"] = False
            self.results["error"] = str(e)
            self.logger.fail(str(e))
            return

        self.logger.info(f"Connecting to {self.host}:{port}")

        self.scanner = MCScanner(self._convert_args_to_dict())
        try:
            self.scanner.configure(self.ip, port, timeout, plctype)
        except ValueError as e:
            self.results["success"] = False
            self.results["error"] = str(e)
            self.logger.fail(str(e))
            return

        if not self.enum_host_info(word_spec, bit_spec):
            return

        self.print_host_info()

        if not self._execute_remote_ops():
            return

        self._analyze_security()

        self._document_gate()

    # ── stages ─────────────────────────────────────────────────────────────

    def create_conn_obj(self) -> bool:
        """read_cputype proves a live MC peer."""
        port = int(getattr(self.args, "port", None) or self.default_port)
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        try:
            identity = self.scanner.read_identity()
        except McError as e:
            if e.end_code == _END_CODE_REMOTE_LOCKED:
                # Remote-password port lock: the CPU answered with a
                # MELSEC end code, which proves a live MC peer (a dead or
                # wrong-protocol server cannot). Count it as connected and
                # let the unlock path run - a locked port is exactly when
                # --remote-unlock is needed.
                self._mc_response_seen = True
                self.results["data"]["identity"] = {}
                self.logger.success(
                    f"Connected to MELSEC PLC at {self.host}:{port} "
                    f"(remote-password port locked - unlock with --remote-unlock)"
                )
                self.logger.security_finding(
                    "Remote password configured",
                    detail="the port answers every command with the locked "
                    "end code 0xC201 - a remote password is configured and "
                    "locked; unlock (--remote-unlock --mc-password) to read",
                )
                return True
            self._classify_mc_error(e)
            return False
        self._mc_response_seen = True
        self.results["data"]["identity"] = identity
        self.logger.success(f"Connected to MELSEC PLC at {self.host}:{port}")
        return True

    def _classify_mc_error(self, e: McError) -> None:
        """Map a McError to connect-failure vocabulary from its cause chain."""
        import socket as _socket

        from oida.utils.protocol_helpers import classify_connection_failure

        cause = e.__cause__ or e
        if not isinstance(e, McConnectError) and isinstance(
            cause, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)
        ):
            # The TCP connect succeeded and the peer then dropped the session:
            # a live service, not a closed port - no connect vocabulary.
            msg = f"MC peer closed the session after connect: {cause}"
            self.results["success"] = False
            self.results["error"] = msg
            self.logger.fail(msg)
            return
        if isinstance(cause, (ConnectionRefusedError, ConnectionResetError, BrokenPipeError)):
            self.record_connect_failure(classify_connection_failure(cause), exc=cause)
            return
        if isinstance(cause, _socket.timeout):
            self.record_connect_failure("timeout", exc=cause)
            return
        if isinstance(cause, OSError):
            self.record_connect_failure(classify_connection_failure(cause), exc=cause)
            return
        # pymcprotocol raises on non-MC servers (unpack/parse errors) - live
        # peer, wrong protocol: plain failure, not connect vocabulary.
        self.results["success"] = False
        self.results["error"] = str(e)
        self.logger.fail(str(e))

    def enum_host_info(self, word_spec=None, bit_spec=None) -> bool:
        if not self.create_conn_obj():
            return False
        data = self.results["data"]
        if word_spec:
            data["word_reads"] = [self._run_word_read(word_spec)]
        if bit_spec:
            data["bit_reads"] = [self._run_bit_read(bit_spec)]
        return True

    def _run_word_read(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        out: Dict[str, Any] = {"device": spec["device"], "words": []}
        try:
            out["words"] = self.scanner.read_words(spec["device"], spec["count"])
        except McError as e:
            out["error"] = str(e)
            self.logger.fail(f"Word read {spec['device']} failed: {e}")
            self._stamp_read_failure(out["error"])
        return out

    def _run_bit_read(self, spec: Dict[str, Any]) -> Dict[str, Any]:
        if self.scanner is None:
            raise RuntimeError("scanner is not set")
        out: Dict[str, Any] = {"device": spec["device"], "bits": []}
        try:
            out["bits"] = self.scanner.read_bits(spec["device"], spec["count"])
        except McError as e:
            out["error"] = str(e)
            self.logger.fail(f"Bit read {spec['device']} failed: {e}")
            self._stamp_read_failure(out["error"])
        return out

    def _stamp_read_failure(self, msg: str) -> None:
        """A requested read that errored is a failed scan (not success=None -> True)."""
        self.results["success"] = False
        if not self.results.get("error"):
            self.results["error"] = msg

    def _execute_remote_ops(self) -> bool:
        """Run any requested remote operation; every one requires --confirm.

        Returns False when the flow must stop (refused confirm stamps its
        own failure). Reads (if any) have already run by this point; the
        remote ops append to data["remote_ops"].
        """
        args = self.args
        ops = {
            "run": bool(getattr(args, "remote_run", False)),
            "stop": bool(getattr(args, "remote_stop", False)),
            "pause": bool(getattr(args, "remote_pause", False)),
            "reset": bool(getattr(args, "remote_reset", False)),
            "latchclear": bool(getattr(args, "remote_latchclear", False)),
            "lock": bool(getattr(args, "remote_lock", False)),
            "unlock": bool(getattr(args, "remote_unlock", False)),
        }
        requested = [name for name, on in ops.items() if on]
        if not requested:
            return True

        names = ", ".join(f"--remote-{n}" for n in requested)
        if not self.require_confirm(f"remote operation(s) {names}"):
            return False

        password = getattr(args, "mc_password", "") or ""
        force_exec = bool(getattr(args, "force_exec", False))
        clear_mode = int(getattr(args, "clear_mode", 0) or 0)
        if self.scanner is None:
            raise RuntimeError("scanner is not set")

        results: List[Dict[str, Any]] = []
        for name in requested:
            entry: Dict[str, Any] = {"operation": name}
            try:
                if name == "run":
                    entry["result"] = str(self.scanner.remote_run(clear_mode, force_exec))
                elif name == "stop":
                    entry["result"] = str(self.scanner.remote_stop())
                elif name == "pause":
                    entry["result"] = str(self.scanner.remote_pause(force_exec))
                elif name == "reset":
                    entry["result"] = str(self.scanner.remote_reset())
                elif name == "latchclear":
                    entry["result"] = str(self.scanner.remote_latchclear())
                elif name == "lock":
                    entry["result"] = str(self.scanner.remote_lock(password, False))
                elif name == "unlock":
                    entry["result"] = str(self.scanner.remote_unlock(password, False))
            except McError as e:
                entry["error"] = str(e)
                if e.end_code:
                    entry["end_code"] = e.end_code
                self.logger.fail(f"remote_{name} failed: {e}")
                # Password end codes prove a configured remote password
                # exists - the opposite of the no-auth default and itself a
                # finding when it is a weak guess. That answer IS the probe
                # result, so only other rejections fail the scan.
                if e.end_code not in _REMOTE_PASSWORD_END_CODES:
                    self._stamp_read_failure(f"remote_{name} failed: {e}")
                else:
                    self.logger.security_finding(
                        "Remote password configured",
                        detail=f"remote_{name} was rejected with a remote-password "
                        f"end code ({e.end_code}) - the PLC enforces a remote password "
                        f"on this port",
                    )
            except ValueError as e:
                # pymcprotocol validates args client-side (clear-mode range,
                # password length) and raises bare ValueError; record it per
                # operation instead of letting it abort the finished scan.
                entry["error"] = str(e)
                self.logger.fail(f"remote_{name} rejected: {e}")
                self._stamp_read_failure(f"remote_{name} rejected: {e}")
            results.append(entry)
        self.results["data"]["remote_ops"] = results
        return True

    def print_host_info(self):
        identity = self.results["data"].get("identity") or {}
        if identity:
            self.logger.display(f"  CPU type:      {identity.get('cpu_type', '')}")
            self.logger.display(f"  CPU code:      {identity.get('cpu_code', '')}")
        for r in self.results["data"].get("word_reads", []):
            if "error" in r:
                continue
            words = r.get("words") or []
            self.logger.display(
                f"  {r['device']} words:   {' '.join(f'{w & 0xFFFF:04X}' for w in words)}"
            )
        for r in self.results["data"].get("bit_reads", []):
            if "error" in r:
                continue
            bits = r.get("bits") or []
            self.logger.display(
                f"  {r['device']} bits:    {''.join('1' if b else '0' for b in bits)}"
            )

    def _analyze_security(self):
        # MC has no authentication: any peer that reaches the port can read
        # devices and (with the gated ops above) change CPU state.
        self.logger.security_finding(
            "No authentication",
            detail="MC/MELSEC carries no authentication - CPU identity and "
            "device data are readable by any network peer, and remote "
            "RUN/STOP/RESET are available to it too",
        )
        self.logger.security_finding(
            "No encryption",
            detail="MC 3E binary frames are plaintext - device data and any "
            "remote-operation password travel in cleartext",
        )

    def _document_gate(self):
        """P1 false-positive guard: success requires a parsed MC response."""
        if not self._mc_response_seen:
            self.results["success"] = False
            if not self.results["error"]:
                self.results["error"] = "No MC response received"

    def cleanup(self):
        if self.scanner is not None:
            try:
                self.scanner.disconnect(None)
            except Exception as e:
                self.logger.debug(f"scanner cleanup failed: {e}")
