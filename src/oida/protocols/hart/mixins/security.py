"""
HART Security Mixin

Handles security testing and authentication:
- Device lock state reading (Command 76)
- Lock/unlock operations (Command 71)
- Comprehensive security analysis (write/calibration commands, encryption)

HART has no lock password: Command 71 carries a single lock-code byte
(0 unlock, 1 lock temporary, 2 lock permanent, 3 lock all), and a lock is
released by the master that set it. There is nothing to brute force.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Dict, List

if TYPE_CHECKING:
    from oida.utils.mixin_protocol import ScannerMixin as _ScannerBase
else:
    _ScannerBase = object

# Command 71 request byte
LOCK_CODE_UNLOCK = 0
LOCK_CODE_TEMPORARY = 1

# Command 76 response bitfield
LOCK_STATUS_LOCKED = 0x01
LOCK_STATUS_PERMANENT = 0x02
LOCK_STATUS_BY_PRIMARY = 0x04
LOCK_STATUS_CONFIG_LOCKED = 0x08
LOCK_STATUS_BY_GATEWAY = 0x10


def lock_state_from_status(status: int) -> int:
    """Map a ``read_lock_status`` result to a LockState value.

    Negative values (LockState.UNKNOWN / NOT_SUPPORTED) pass through.
    """
    from oida.protocols.hart.scanner import LockState

    if status < 0:
        return status
    if not status & LOCK_STATUS_LOCKED:
        return LockState.UNLOCKED
    if status & LOCK_STATUS_PERMANENT:
        return LockState.PERMANENTLY_LOCKED
    return LockState.LOCKED


def decode_lock_status(status: int) -> Dict[str, bool]:
    """Decode the Command 76 lock status bitfield."""
    return {
        "device_locked": bool(status & LOCK_STATUS_LOCKED),
        "lock_permanent": bool(status & LOCK_STATUS_PERMANENT),
        "locked_by_primary": bool(status & LOCK_STATUS_BY_PRIMARY),
        "configuration_locked": bool(status & LOCK_STATUS_CONFIG_LOCKED),
        "locked_by_gateway": bool(status & LOCK_STATUS_BY_GATEWAY),
    }


class SecurityMixin(_ScannerBase):
    """Mixin providing security testing and authentication operations."""

    def read_lock_state(self) -> int:
        """Read device lock state (Command 76).

        The response byte is a bitfield (see ``decode_lock_status``), not an
        enum; only bits 0 (locked) and 1 (permanent) select the state.

        Returns:
            Lock state: 0=Unlocked, 1=Locked, 2=Permanently Locked,
                       -1=Unknown, -2=Not Supported
        """
        return lock_state_from_status(self.read_lock_status())

    def read_lock_status(self) -> int:
        """Read the raw Command 76 lock status byte.

        Returns:
            The status bitfield (0..255), LockState.NOT_SUPPORTED, or
            LockState.UNKNOWN when there was no usable answer.
        """
        from oida.protocols.hart.scanner import LockState
        from oida.protocols.hart.hartip import HARTResponseCode, HARTIPTimeoutError

        client = self.client
        if not client:
            return LockState.UNKNOWN

        try:
            response = client.read_lock_state(self.poll_address)

            if response.response_code in (
                HARTResponseCode.UNDEFINED_COMMAND,
                HARTResponseCode.CMD_NOT_IMPLEMENTED,
            ):
                return LockState.NOT_SUPPORTED

            if response.response_code == 0 and len(response.payload) >= 1:
                return response.payload[0]

        except (HARTIPTimeoutError, TimeoutError) as e:
            self.logger.debug(f"Failed to get response: {e}")
        except Exception as e:
            self.logger.debug(f"Error reading lock state: {e}")

        return LockState.UNKNOWN

    def _send_lock_code(self, lock_code: int) -> bool:
        """Send Command 71 with its one-byte lock code; True on response code 0."""
        from oida.protocols.hart.hartip import HARTCommand

        client = self.client
        if not client:
            return False

        try:
            response = client.send_command(
                HARTCommand.LOCK_DEVICE,  # Command 71
                self.poll_address,
                bytes([lock_code]),
            )
            return response.response_code == 0
        except Exception as e:
            self.logger.debug(f"Lock device (cmd 71, code {lock_code}) send failed: {e}")
            return False

    def try_unlock(self) -> bool:
        """Unlock the device (Command 71, lock code 0).

        Only the master that set the lock can release it; a device locked by
        another master answers with an error response code.
        """
        return self._send_lock_code(LOCK_CODE_UNLOCK)

    def try_lock(self) -> bool:
        """Lock the device until power cycle (Command 71, lock code 1)."""
        return self._send_lock_code(LOCK_CODE_TEMPORARY)

    def security_analysis(self, probe_categories=None) -> List[Dict[str, Any]]:
        """Perform security analysis of HART device.

        Args:
            probe_categories: which mutating command groups to actually transmit
                under --confirm. None (default, e.g. --security/full) probes all
                groups. Otherwise a subset of {"write", "dangerous"} so a
                category-scoped caller (--probe-write vs --probe-calibration)
                only puts its own commands on the wire -- e.g. --probe-write
                must not transmit Cmd 42 Master Reset.
        """
        from oida.protocols.hart.hartip import HARTResponseCode

        findings = []

        if not self.client:
            return [{"issue": "Not connected"}]

        probe_all = probe_categories is None
        probe_write = probe_all or "write" in probe_categories
        probe_dangerous = probe_all or "dangerous" in probe_categories

        findings.append(
            {
                "issue": "No authentication",
                "description": "HART protocol has no authentication mechanism. "
                "Anyone with network access can read/write device.",
            }
        )

        # Probing write/calibration commands (6/17/18/.../42 Master Reset,
        # 45/46 trim) transmits real mutating commands to live instrumentation.
        # Sending an empty payload may still be accepted by some devices, so
        # these accessibility probes are gated behind --confirm exactly like the
        # named write / master-reset / fuzz paths. Without --confirm the analysis
        # is limited to non-mutating reachability/status reads below.
        if self.confirm and probe_write:
            write_commands = [
                (6, "Write Polling Address"),
                (17, "Write Message"),
                (18, "Write Tag/Descriptor/Date"),
                (19, "Write Final Assembly Number"),
                (35, "Write Primary Variable Range"),
                (44, "Write Primary Variable Units"),
                (45, "Trim Loop Current Zero"),
                (46, "Trim Loop Current Gain"),
                (34, "Write Damping Value"),
            ]

            for cmd, name in write_commands:
                try:
                    response = self.client.send_command(cmd, self.poll_address, b"")
                    if response.response_code not in [
                        HARTResponseCode.UNDEFINED_COMMAND,
                        HARTResponseCode.CMD_NOT_IMPLEMENTED,
                    ]:
                        findings.append(
                            {
                                "issue": f"Write command accessible: {name}",
                                "description": f"Command {cmd} ({name}) is accessible and may allow "
                                "configuration changes.",
                                "command": cmd,
                            }
                        )
                except Exception as e:
                    self.logger.debug(f"Write-command probe (cmd {cmd}) failed: {e}")

        if self.confirm and probe_dangerous:
            dangerous_commands = [
                (42, "Master Reset"),
                (43, "Set Device Variable Zero"),
                (45, "Trim Loop Current Zero"),
                (46, "Trim Loop Current Gain"),
            ]

            for cmd, name in dangerous_commands:
                try:
                    response = self.client.send_command(cmd, self.poll_address, b"")
                    if response.response_code not in [
                        HARTResponseCode.UNDEFINED_COMMAND,
                        HARTResponseCode.CMD_NOT_IMPLEMENTED,
                        HARTResponseCode.IN_WRITE_PROTECT_MODE,
                    ]:
                        findings.append(
                            {
                                "issue": f"Dangerous command accessible: {name}",
                                "description": f"Command {cmd} ({name}) could cause device "
                                "malfunction or calibration loss.",
                                "command": cmd,
                            }
                        )
                except Exception as e:
                    self.logger.debug(f"Dangerous-command probe (cmd {cmd}) failed: {e}")

        if not self.confirm:
            findings.append(
                {
                    "issue": "Write/calibration accessibility probes skipped",
                    "description": "Active probing of write and dangerous commands "
                    "(Cmd 6/17/18/42 Master Reset, 45/46 trim) requires --confirm. "
                    "Re-run with --confirm to test command accessibility against this device.",
                }
            )

        # Cmd 38 (Reset Config Changed Flag) is itself a mutating write; probe it
        # only under --confirm and only when the write group is in scope (it is
        # used here purely to detect write-protect via IN_WRITE_PROTECT_MODE).
        if self.confirm and probe_write:
            try:
                response = self.client.send_command(38, self.poll_address, b"")
                if response.response_code == HARTResponseCode.IN_WRITE_PROTECT_MODE:
                    findings.append(
                        {
                            "issue": "Write protect enabled",
                            "description": "Device has write protection enabled, "
                            "limiting remote configuration changes.",
                        }
                    )
                else:
                    findings.append(
                        {
                            "issue": "Write protect disabled",
                            "description": "Device does not have write protection enabled. "
                            "Configuration can be modified remotely.",
                        }
                    )
            except Exception as e:
                self.logger.debug(f"Write-protect probe (cmd 38) failed: {e}")

        # HART-SEC-010: v1-no-TLS finding
        if self.server_version == 1:
            findings.append(
                {
                    "id": "HART-SEC-010",
                    "issue": "HART-IP v1 server (no TLS support)",
                    "description": "Server only supports HART-IP v1 (plaintext). "
                    "All communication is unencrypted and unauthenticated.",
                    "recommendation": "Upgrade to HART-IP v2 with TLS/PSK support",
                }
            )

        # HART-SEC-011: Check extended device status for anomalies
        try:
            additional_status = self.read_additional_status()
            decoded = additional_status.get("extended_device_status_decoded", {})
            if decoded:
                alerts = [k for k, v in decoded.items() if v]
                if alerts:
                    findings.append(
                        {
                            "id": "HART-SEC-011",
                            "issue": "Device status flags active",
                            "description": f"Active status flags: {', '.join(alerts)}",
                        }
                    )
        except Exception as e:
            self.logger.debug(f"Failed to get additional_status: {e}")

        return findings
