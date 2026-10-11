"""ResilientSniffer: AsyncSniffer wrapper with interface recovery, shared by
the scapy-based passive listeners.
"""

import threading
import time
from typing import Callable, Optional

from oida.protocols.discovery.netutil import is_interface_up
from oida.utils.ics_logger import get_module_logger


logger = get_module_logger(__name__)


class ResilientSniffer:
    """AsyncSniffer wrapper that handles interface flapping.

    If the interface goes down, waits for it to come back up and restarts capture.
    """

    def __init__(
        self,
        interface: str,
        packet_handler: Callable,
        timeout: float,
        bpf_filter: Optional[str] = None,
        recovery_timeout: float = 10.0,
        nxc_logger=None,
    ):
        self.interface = interface
        self.packet_handler = packet_handler
        self.timeout = timeout
        self.bpf_filter = bpf_filter
        self.recovery_timeout = recovery_timeout
        self.nxc_logger = nxc_logger  # NXC-style logger for user-visible messages
        self._sniffer = None
        self._stop_event = threading.Event()
        self._interface_errors = 0

    def _log(self, level: str, msg: str):
        """Log message using NXC logger if available, else Python logger."""
        if self.nxc_logger:
            if level == "warning":
                self.nxc_logger.fail(msg)
            elif level == "info":
                self.nxc_logger.info(msg)
            elif level == "success":
                self.nxc_logger.success(msg)
            else:
                self.nxc_logger.display(msg)
        else:
            getattr(logger, level, logger.info)(msg)

    def run(self) -> int:
        """Run sniffer for the configured timeout.

        Returns number of interface recovery events (0 = no issues).
        """
        from scapy.all import AsyncSniffer, conf

        conf.verb = 0
        end_time = time.time() + self.timeout

        while time.time() < end_time and not self._stop_event.is_set():
            remaining = end_time - time.time()
            if remaining <= 0:
                break

            # Check interface state before starting
            if not is_interface_up(self.interface):
                self._log("warning", f"Interface {self.interface} is down, waiting...")
                self._wait_for_interface(min(remaining, self.recovery_timeout))
                if not is_interface_up(self.interface):
                    self._log("warning", f"Interface {self.interface} still down, aborting")
                    break
                self._interface_errors += 1
                self._log("success", f"Interface {self.interface} recovered, restarting capture")

            try:
                self._sniffer = AsyncSniffer(
                    iface=self.interface,
                    filter=self.bpf_filter,
                    prn=self.packet_handler,
                    store=False,
                )
                self._sniffer.start()

                # Sleep in small increments, checking interface state
                sleep_end = time.time() + min(remaining, 2.0)
                while time.time() < sleep_end and not self._stop_event.is_set():
                    time.sleep(0.2)
                    # Check interface state directly (more reliable than sniffer.running)
                    if not is_interface_up(self.interface):
                        raise OSError(f"Interface {self.interface} went down")

                self._sniffer.stop()

            except OSError as e:
                # Interface error - try to recover
                self._log("warning", f"Sniffer: {e}")
                self._interface_errors += 1
                if self._sniffer:
                    try:
                        self._sniffer.stop()
                    except OSError as e:
                        logger.debug(f"ARP: sniffer stop error: {e}")
                # Wait for interface recovery
                self._log("info", f"Waiting for {self.interface} to recover...")
                if not self._wait_for_interface(min(remaining, self.recovery_timeout)):
                    self._log("warning", f"Interface {self.interface} did not recover in time")
                    break
                self._log("success", f"Interface {self.interface} recovered, resuming capture")

            except Exception as e:
                logger.debug(f"Sniffer exception: {e}")
                break

        return self._interface_errors

    def _wait_for_interface(self, timeout: float) -> bool:
        """Wait for interface to come back up."""
        start = time.time()
        while time.time() - start < timeout:
            if self._stop_event.is_set():
                return False
            if is_interface_up(self.interface):
                return True
            time.sleep(0.5)
        return False

    def stop(self) -> None:
        """Stop the sniffer."""
        self._stop_event.set()
        if self._sniffer and self._sniffer.running:
            try:
                self._sniffer.stop()
            except OSError as e:
                logger.debug(f"ARP: sniffer stop error on stop(): {e}")
