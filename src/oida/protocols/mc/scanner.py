"""
Mitsubishi MC/MELSEC Layer-1 scanner.

Read-only client for the MELSEC Communication (MC) protocol over the
pure-Python ``pymcprotocol`` 3E-frame client (binary SLMP; 1E/4E frames
are not offered). Device addressing is MELSEC-style: D (data register),
M (internal relay), X/Y (I/O), W (link register), B (link relay).

The read surface proves the link and the CPU identity (read_cputype)
and can batch/random-read devices. The remote-operation surface
(remote_run/stop/pause/reset/latchclear/lock/unlock) is a state-change
surface on a real PLC: the Layer-2 runner exposes it strictly behind
--confirm.

Wire reference: the 3E frame layout (subheader 0x5000/0xD000, LE length
and end code, status at offset 9 / data at 11) as implemented and parsed
by pymcprotocol, exercised against the in-repo mock PLC
(docker/mocks/services/mc).
"""

import socket
from typing import Any, Dict, List, Optional

from oida.utils.base_scanner import BaseScanner
from oida.utils.lazy_import import lazy_import

pymcprotocol = lazy_import("pymcprotocol", "mc")

# Bounded batch sizes (defensive against over-requests; matches what one
# 3E frame carries comfortably).
MAX_POINTS = 256

_PLCTYPES = ("Q", "L", "QnA", "iQ-R", "iQ-L")


class McError(Exception):
    """MC client failure (transport, framing, end code).

    ``end_code`` carries the PLC's non-zero 3E end code (e.g. "0xC059")
    when the peer answered and rejected the request; None otherwise.
    """

    def __init__(self, message: str, end_code: Optional[str] = None):
        super().__init__(message)
        self.end_code = end_code


class McConnectError(McError):
    """The TCP connect itself failed (no MC peer reached yet)."""


_RESP_SUBHEADER_BIN = b"\xd0\x00"
_RESP_HEADER_LEN = 9  # subheader(2) net(1) pc(1) io(2) sta(1) length(2)
_RESP_MIN_LEN = 11  # header + 2-byte end code


def _validate_binary_reply(recv_data: bytes) -> None:
    """Reject anything that is not a complete 3E binary response frame.

    pymcprotocol decodes the end code with int.from_bytes, which maps an
    empty or short buffer to 0 ("no error"), so an unvalidated reply from
    any TCP service that closes or sends junk would look like success.
    """
    if len(recv_data) < _RESP_MIN_LEN:
        raise McError(f"MC reply too short ({len(recv_data)} bytes < {_RESP_MIN_LEN})")
    if recv_data[:2] != _RESP_SUBHEADER_BIN:
        raise McError(f"MC reply has bad subheader {recv_data[:2].hex()} (expected d000)")
    declared = int.from_bytes(recv_data[7:9], "little")
    if declared != len(recv_data) - _RESP_HEADER_LEN:
        raise McError(
            f"MC reply length mismatch: header says {declared} bytes after the length "
            f"field, received {len(recv_data) - _RESP_HEADER_LEN}"
        )


def _make_client(plctype: str) -> Any:
    """pymcprotocol Type3E with framed receive and validated replies."""
    import pymcprotocol as _pymc

    class _StrictType3E(_pymc.Type3E):  # type: ignore[misc, name-defined]
        def _recv(self):
            # One recv() may return a partial frame; read by the length field.
            buf = b""
            while len(buf) < _RESP_HEADER_LEN:
                chunk = self._sock.recv(self._SOCKBUFSIZE)
                if not chunk:
                    return buf
                buf += chunk
            total = _RESP_HEADER_LEN + int.from_bytes(buf[7:9], "little")
            while len(buf) < total:
                chunk = self._sock.recv(self._SOCKBUFSIZE)
                if not chunk:
                    break
                buf += chunk
            return buf

        def _check_cmdanswer(self, recv_data):
            if self.commtype == _pymc.mcprotocolconst.COMMTYPE_BINARY:
                _validate_binary_reply(recv_data)
            else:
                raise McError("MC ASCII replies are unsupported")
            return super()._check_cmdanswer(recv_data)

    return _StrictType3E(plctype=plctype)


class MCScanner(BaseScanner):
    """Read-mostly MELSEC MC client; remote ops exist for the gated path."""

    def get_protocol_name(self) -> str:
        return "mc"

    def get_default_port(self) -> int:
        # MC has no fixed port: it is whatever the Ethernet module is
        # configured to open. 5007 (the MELSOFT/GX Works TCP port) is only
        # a starting point; real targets usually need -p.
        return 5007

    def check_dependencies(self) -> bool:
        try:
            import pymcprotocol  # noqa: F401
        except ImportError:
            return False
        return True

    def __init__(self, args: Optional[Dict[str, Any]] = None):
        super().__init__(args or {"rhost": "127.0.0.1"})
        self.protocol_name = "MC"
        self.host = ""
        self.port = self.get_default_port()
        self.timeout = 5.0
        self.plctype = "Q"
        self._client: Any = None

    def configure(self, host: str, port: int, timeout: float, plctype: str = "Q") -> None:
        if plctype not in _PLCTYPES:
            raise ValueError(f"Unknown MC PLC type '{plctype}'. Supported: {', '.join(_PLCTYPES)}")
        self.host = host
        self.port = int(port or self.get_default_port())
        self.timeout = float(timeout)
        self.plctype = plctype

    def _require_client(self) -> Any:
        if self._client is None:
            client = _make_client(self.plctype)
            client.setaccessopt(commtype="binary")
            # pymcprotocol's soc_timeout is in SECONDS (settimeout() takes
            # it directly), not milliseconds - a 1000x multiplier turned a
            # --timeout 5 scan into a 5000 s hang.
            client.soc_timeout = float(self.timeout)
            try:
                client.connect(self.host, self.port)
            except Exception as e:
                raise McConnectError(f"MC connect to {self.host}:{self.port} failed: {e}") from e
            self._client = client
        return self._client

    # -- BaseScanner surface ------------------------------------------------

    def connect(self) -> Any:
        return self._require_client()

    def disconnect(self, connection: Any) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception as e:
                # Teardown is best-effort; a failing close must not mask the
                # scan's actual result.
                self.logger.debug(f"MC client close failed: {e}")
            self._client = None

    def discover(self, connection: Any) -> Dict[str, Any]:
        return self.read_identity()

    # -- reads --------------------------------------------------------------

    def read_identity(self) -> Dict[str, Any]:
        """read_cputype proves the link; returns (type, code)."""
        client = self._require_client()
        try:
            cpu_type, cpu_code = client.read_cputype()
        except Exception as e:
            raise McError(
                f"MC read_cputype failed: {e}", end_code=getattr(e, "errorcode", None)
            ) from e
        # The 3E response pads the type to 16 bytes; strip the padding.
        cpu_type = str(cpu_type).rstrip("\x00 ").strip()
        cpu_code = str(cpu_code).rstrip("\x00 ").strip()
        if not cpu_type:
            raise McError("MC read_cputype returned an empty CPU type - not an MC peer")
        return {"cpu_type": cpu_type, "cpu_code": cpu_code}

    def read_words(self, headdevice: str, count: int) -> List[int]:
        count = min(int(count), MAX_POINTS)
        client = self._require_client()
        try:
            values = client.batchread_wordunits(headdevice=headdevice, readsize=count)
        except Exception as e:
            raise McError(f"MC batch word read {headdevice} failed: {e}") from e
        return [int(v) for v in list(values)[:count]]

    def read_bits(self, headdevice: str, count: int) -> List[bool]:
        count = min(int(count), MAX_POINTS)
        client = self._require_client()
        try:
            values = client.batchread_bitunits(headdevice=headdevice, readsize=count)
        except Exception as e:
            raise McError(f"MC batch bit read {headdevice} failed: {e}") from e
        return [bool(v) for v in list(values)[:count]]

    # -- remote operations (STATE-CHANGE: gated at Layer 2) ------------------

    def _remote(self, operation: str, *call_args: Any) -> Any:
        """Call a pymcprotocol remote op, mapping its errors to McError.

        The library raises its own MCProtocolError / UnsupportedComandError
        for a non-zero end code and socket errors for transport loss; both
        become McError (with the end code when the PLC answered) so the
        runner records them per operation. ValueError passes through: it is
        the library's client-side argument check, raised before anything
        is sent.
        """
        client = self._require_client()
        try:
            return getattr(client, operation)(*call_args)
        except ValueError:
            raise
        except Exception as e:
            end_code = getattr(e, "errorcode", None)
            if end_code is None and type(e).__name__ == "UnsupportedComandError":
                end_code = "0xC059"  # the one end code the library maps to its own type
            raise McError(f"MC {operation} failed: {e}", end_code=end_code) from e

    def remote_run(self, clear_mode: int = 0, force_exec: bool = False) -> Any:
        return self._remote("remote_run", clear_mode, force_exec)

    def remote_stop(self) -> Any:
        return self._remote("remote_stop")

    def remote_pause(self, force_exec: bool = False) -> Any:
        return self._remote("remote_pause", force_exec)

    def remote_reset(self) -> Any:
        """Remote RESET (0x1006). pymcprotocol's own version swallows every
        error, so the frame is sent here and the reply judged explicitly.

        A CPU that accepts the reset drops the link: EOF or a timeout after
        the send is the expected outcome. A non-zero end code is McError.
        """
        client = self._require_client()
        try:
            request = client._make_commanddata(0x1006, 0x0000) + client._encode_value(
                0x0001, mode="short"
            )
            client._send(client._make_senddata(request))
            client._sock.settimeout(1)
            try:
                recv_data = client._recv()
            except (socket.timeout, OSError):
                recv_data = b""
            if recv_data:
                try:
                    client._check_cmdanswer(recv_data)
                except McError:
                    raise
                except Exception as e:
                    raise McError(
                        f"MC remote_reset failed: {e}", end_code=getattr(e, "errorcode", None)
                    ) from e
        except McError:
            raise
        except Exception as e:
            raise McError(f"MC remote_reset failed: {e}") from e
        # The CPU restarts its Ethernet stack: drop this session so the next
        # operation reconnects instead of using a dead socket.
        self.disconnect(None)
        return None

    def remote_latchclear(self) -> Any:
        return self._remote("remote_latchclear")

    def remote_lock(self, password: str = "", request_input: bool = False) -> Any:
        return self._remote("remote_lock", password, request_input)

    def remote_unlock(self, password: str = "", request_input: bool = False) -> Any:
        return self._remote("remote_unlock", password, request_input)
