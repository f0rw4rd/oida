"""SECS/GEM (HSMS) Layer-1 scanner.

Host-side client for SEMI E5 (SECS-II) over E37 (HSMS-SS, TCP) using the
pure-Python ``secsgem`` library. We connect ACTIVE to the equipment's
PASSIVE port (the fab orientation: host connects, equipment listens).

The read surface proves the link with the S1F1 are-you-there handshake
and then surveys the GEM model: status variables (S1F11/F12, S1F3/F4),
equipment constants (S2F29/F30, S2F13/F14), alarms (S5F5/F6), process
programs (S7F19/F20). The remote-command surface (S2F41) changes
equipment state and is exposed strictly behind --confirm at Layer 2.

Every HSMS timer is bounded at construction: the secsgem defaults
(t3 = 45 s reply timeout) would make a dead-port scan hang for the
better part of a minute per message.
"""

import socket
from typing import Any, Dict, List, Optional

from oida.utils.base_scanner import BaseScanner
from oida.utils.lazy_import import lazy_import

secsgem = lazy_import("secsgem", "secs")

# Bounded request size for SVID/ECID lists.
MAX_IDS = 64


class SecsError(Exception):
    """SECS/GEM client failure (transport, HSMS state, SECS-II decode)."""


class SecsTimeoutError(SecsError):
    """No answer within the bounded HSMS timers."""


class SecsLinkError(SecsError):
    """HSMS link did not reach the communicating state."""


def _plain(value: Any, depth: int = 0) -> Any:
    """Flatten a decoded SECS-II structure into JSON-friendly data.

    Follows the iaiops convention: bytes hex-encode (never a raw blob under
    a data label), depth-capped so a hostile reply cannot recurse us out.
    """
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:300]
    if isinstance(value, (bytes, bytearray)):
        return value.hex()[:600]
    if depth > 6:
        return str(value)[:200]
    if isinstance(value, (list, tuple)):
        return [_plain(v, depth + 1) for v in list(value)[: MAX_IDS * 4]]
    if isinstance(value, dict):
        return {str(k): _plain(v, depth + 1) for k, v in list(value.items())[: MAX_IDS * 4]}
    return str(value)[:200]


def _decoded(value: Any) -> Any:
    """Best-effort .get() on an undecoded SecsStreamFunction."""
    if value is None or isinstance(
        value, (list, dict, tuple, str, int, float, bool, bytes, bytearray)
    ):
        return value
    getter = getattr(value, "get", None)
    if callable(getter):
        try:
            return getter()
        except TypeError:
            return value
    return value


class SecsScanner(BaseScanner):
    """GEM host client; S2F41 remote command exists for the gated path."""

    def get_protocol_name(self) -> str:
        return "secs"

    def get_default_port(self) -> int:
        return 5000  # SEMI E37 HSMS-SS default

    def check_dependencies(self) -> bool:
        try:
            import secsgem  # noqa: F401
        except ImportError:
            return False
        return True

    def __init__(self, args: Optional[Dict[str, Any]] = None):
        super().__init__(args or {"rhost": "127.0.0.1"})
        self.protocol_name = "SECS-GEM"
        self.host = ""
        self.port = self.get_default_port()
        self.timeout = 10.0
        self.device_id = 0
        self._handler: Any = None
        self._timeout_applied = False
        self._prev_default_timeout: Optional[float] = None

    def configure(
        self,
        host: str,
        port: int,
        timeout: float,
        device_id: int = 0,
    ) -> None:
        self.host = host
        self.port = int(port or self.get_default_port())
        self.timeout = float(timeout)
        self.device_id = int(device_id) & 0xFFFF

    def _require_handler(self) -> Any:
        """Build+enable the host handler once; bounded timers throughout."""
        try:
            from secsgem.gem import GemHostHandler
            from secsgem.hsms import DeviceType, HsmsConnectMode, HsmsSettings
        except ImportError as e:
            # Route through the lazy proxy so a missing extra raises OIDA's
            # DependencyError (with the pip install hint) instead of a bare
            # ModuleNotFoundError.
            secsgem  # noqa: B018 - the proxy call raises DependencyError
            raise e

        if self._handler is not None:
            return self._handler

        self._preflight_resolve()

        # secsgem's active connector calls socket.connect() with no timeout
        # in a non-daemon thread (OS default: minutes on a blackhole), and
        # disable() waits for that thread, so the process would outlive
        # --timeout. Give its sockets a deadline for the scanner's lifetime;
        # disconnect() restores the previous default.
        if not self._timeout_applied:
            self._prev_default_timeout = socket.getdefaulttimeout()
            socket.setdefaulttimeout(self.timeout)
            self._timeout_applied = True

        # Scale the HSMS timers to the user timeout, but cap every one so a
        # dead port cannot stretch a scan to minutes (defaults: t2=100,
        # t3=45, t5=10, t6=5, t7=8, establish=10). t2 included: secsgem's
        # 100 s protocol-transaction default would let a stalling peer hold
        # the scan far past --timeout.
        t = self.timeout
        settings = HsmsSettings(
            address=self.host,
            port=self.port,
            connect_mode=HsmsConnectMode.ACTIVE,
            device_type=DeviceType.HOST,
            session_id=self.device_id,
            t2=min(t, 10.0),
            t3=min(t * 2, 30.0),
            t5=min(t, 10.0),
            t6=min(t, 5.0),
            t7=min(t, 8.0),
            establish_communication_timeout=min(int(t), 10),
        )
        handler = GemHostHandler(settings)
        try:
            handler.enable()
        except Exception as e:  # noqa: BLE001 - secsgem raises arbitrary exceptions; wrapped below
            raise SecsError(f"HSMS enable failed: {e}") from e
        self._handler = handler
        return handler

    def _preflight_resolve(self) -> None:
        """Resolve the target up front so a bad name fails fast.

        secsgem retries a failed connect forever in a background thread, so
        an unresolvable host would otherwise burn the whole --timeout.
        (A TCP probe is deliberately not used: single-session equipment
        treats the probe as the HSMS session and refuses the real one.)
        """
        try:
            socket.getaddrinfo(self.host, self.port, socket.AF_INET, socket.SOCK_STREAM)
        except OSError as e:
            raise SecsLinkError(f"cannot resolve {self.host}: {e}") from e

    def _wait_communicating(self) -> None:
        handler = self._require_handler()
        try:
            ok = handler.waitfor_communicating(self.timeout)
        except Exception as e:  # noqa: BLE001 - secsgem raises arbitrary exceptions; wrapped below
            raise SecsLinkError(f"HSMS wait failed: {e}") from e
        if not ok:
            state = getattr(handler, "communication_state", None)
            state_name = getattr(state, "current", state)
            raise SecsLinkError(
                f"HSMS link did not reach COMMUNICATING within {self.timeout:g}s "
                f"(state={state_name}) - equipment offline, not PASSIVE, or wrong device id"
            )

    # -- BaseScanner surface ------------------------------------------------

    def connect(self) -> Any:
        self._require_handler()
        self._wait_communicating()
        return self._handler

    def disconnect(self, _connection: Any) -> None:
        if self._handler is not None:
            try:
                self._handler.disable()
            except Exception as e:  # noqa: BLE001 - best-effort teardown
                # Teardown is best-effort; a failing disable must not mask
                # the scan's actual result.
                self.logger.debug(f"HSMS disable failed: {e}")
            self._handler = None
        if self._timeout_applied:
            socket.setdefaulttimeout(self._prev_default_timeout)
            self._timeout_applied = False

    def discover(self, _connection: Any) -> Dict[str, Any]:
        return self.equipment_status()

    # -- reads --------------------------------------------------------------

    def equipment_status(self) -> Dict[str, Any]:
        """S1F1/F2 are-you-there: communication state + identity."""
        handler = self._require_handler()
        self._wait_communicating()
        try:
            raw = handler.are_you_there()
        except Exception as e:  # noqa: BLE001 - secsgem raises arbitrary exceptions; translated below
            self._raise_from_secsgem(e, "S1F1 are-you-there")
        state = getattr(handler, "communication_state", None)
        state_name = getattr(state, "current", state)
        status: Dict[str, Any] = {"communication_state": str(state_name)}
        status.update(self._s1f2_identity(handler, raw))
        return status

    @staticmethod
    def _s1f2_identity(handler: Any, raw: Any) -> Dict[str, Any]:
        """Decode the S1F2 reply into MDLN / SOFTREV.

        secsgem's are_you_there() hands back the raw HSMS message (unlike
        list_svs & co it never decodes), so decode it here. Equipment
        answers S1F2 as L,2 <MDLN A> <SOFTREV A> (SEMI E5); an empty list
        is the host-form reply and carries no identity.
        """
        if raw is None:
            return {"are_you_there": None, "identity_error": "no S1F2 reply to S1F1"}
        try:
            value = _decoded(handler.settings.streams_functions.decode(raw))
        except Exception as e:  # noqa: BLE001 - malformed SECS-II from the peer
            return {
                "are_you_there": None,
                "identity_error": f"S1F2 reply could not be decoded: {e}",
            }
        plain = _plain(value)
        out: Dict[str, Any] = {"are_you_there": plain}
        if isinstance(plain, list) and len(plain) == 2 and all(isinstance(v, str) for v in plain):
            out["mdln"] = plain[0].strip()
            out["softrev"] = plain[1].strip()
        else:
            out["identity_error"] = "S1F2 reply carried no MDLN/SOFTREV"
        return out

    def list_status_variables(self) -> List[Dict[str, Any]]:
        """S1F11/F12 status-variable namelist."""
        handler = self._require_handler()
        self._wait_communicating()
        try:
            raw = handler.list_svs()
        except Exception as e:  # noqa: BLE001 - secsgem raises arbitrary exceptions; translated below
            self._raise_from_secsgem(e, "S1F11 SV namelist")
        out = _plain(_decoded(raw))
        if not isinstance(out, list):
            raise SecsError(f"S1F11 reply was not a list: {type(out).__name__}")
        # Nonconforming equipment may answer a list of scalars; print_host_info
        # rows through .get(), so keep only dict rows (list_alarms precedent).
        return [row for row in out if isinstance(row, dict)]

    def read_status_variables(self, svids: List[int]) -> List[Any]:
        """S1F3/F4 status-variable values for the given SVIDs."""
        ids = [int(i) for i in (svids or [])][:MAX_IDS]
        if not ids:
            raise SecsError("no SVIDs to read")
        handler = self._require_handler()
        self._wait_communicating()
        try:
            raw = handler.request_svs(ids)
        except Exception as e:  # noqa: BLE001 - secsgem raises arbitrary exceptions; translated below
            self._raise_from_secsgem(e, "S1F3 SV values")
        out = _plain(_decoded(raw))
        if not isinstance(out, list):
            out = [out]
        return out

    def list_equipment_constants(self) -> List[Dict[str, Any]]:
        """S2F29/F30 equipment-constant namelist."""
        handler = self._require_handler()
        self._wait_communicating()
        try:
            raw = handler.list_ecs()
        except Exception as e:  # noqa: BLE001 - secsgem raises arbitrary exceptions; translated below
            self._raise_from_secsgem(e, "S2F29 EC namelist")
        out = _plain(_decoded(raw))
        if not isinstance(out, list):
            raise SecsError(f"S2F29 reply was not a list: {type(out).__name__}")
        return [row for row in out if isinstance(row, dict)]

    def read_equipment_constants(self, ecids: List[int]) -> List[Any]:
        """S2F13/F14 equipment-constant values for the given ECIDs."""
        ids = [int(i) for i in (ecids or [])][:MAX_IDS]
        if not ids:
            raise SecsError("no ECIDs to read")
        handler = self._require_handler()
        self._wait_communicating()
        try:
            raw = handler.request_ecs(ids)
        except Exception as e:  # noqa: BLE001 - secsgem raises arbitrary exceptions; translated below
            self._raise_from_secsgem(e, "S2F13 EC values")
        out = _plain(_decoded(raw))
        if not isinstance(out, list):
            out = [out]
        return out

    def list_alarms(self) -> List[Dict[str, Any]]:
        """S5F5/F6 alarm list."""
        handler = self._require_handler()
        self._wait_communicating()
        try:
            raw = handler.list_alarms()
        except Exception as e:  # noqa: BLE001 - secsgem raises arbitrary exceptions; translated below
            self._raise_from_secsgem(e, "S5F5 alarm list")
        out = _plain(_decoded(raw))
        if not isinstance(out, list):
            raise SecsError(f"S5F5 reply was not a list: {type(out).__name__}")
        out = [row for row in out if isinstance(row, dict)]
        return out

    def list_process_programs(self) -> Dict[str, Any]:
        """S7F19/F20 process-program directory.

        Process-program transfer is an OPTIONAL GEM capability; secsgem's
        equipment does not implement S7F19 and hands back the undecoded
        message bytes. Detect that and say so instead of hex-under-a-label.
        """
        handler = self._require_handler()
        self._wait_communicating()
        try:
            raw = handler.get_process_program_list()
        except Exception as e:  # noqa: BLE001 - secsgem raises arbitrary exceptions; translated below
            self._raise_from_secsgem(e, "S7F19 PP directory")
        out = _decoded(raw)
        if isinstance(out, (bytes, bytearray)):
            return {
                "error": (
                    "S7F19 process-program directory not available - the "
                    "equipment did not return a decodable reply (process-"
                    "program transfer is an optional GEM capability)"
                )
            }
        plain = _plain(out)
        if not isinstance(plain, list):
            return {"error": f"S7F19 reply was not a list: {type(plain).__name__}"}
        return {"count": len(plain), "process_programs": plain}

    # -- remote command (STATE-CHANGE: gated at Layer 2) ---------------------

    def send_remote_command(self, rcmd: str, params: Optional[List[Any]] = None) -> Dict[str, Any]:
        """S2F41 remote command (e.g. START/STOP). Changes equipment state."""
        handler = self._require_handler()
        self._wait_communicating()
        try:
            raw = handler.send_remote_command(rcmd, params or [])
        except Exception as e:  # noqa: BLE001 - secsgem raises arbitrary exceptions; translated below
            self._raise_from_secsgem(e, f"S2F41 remote command {rcmd}")
        return _plain(_decoded(raw))

    # -- error translation ----------------------------------------------------

    def _raise_from_secsgem(self, e: Exception, what: str) -> None:
        """Re-raise a secsgem failure with the cause chain intact."""
        if isinstance(e, (TimeoutError,)):
            raise SecsTimeoutError(f"{what} timed out") from e
        raise SecsError(f"{what} failed: {e}") from e
