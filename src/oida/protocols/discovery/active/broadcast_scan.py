"""Shared send-broadcast-then-collect loop for the single-probe UDP scanners.

Each scanner passes its own module's socket helpers in, so tests that patch
``create_udp_socket`` / ``get_all_broadcast_addresses`` on that module still
drive the loop.
"""

import time
from typing import Callable, Dict, List, Optional, Set

from oida.protocols.discovery.model import DiscoveredDevice
from oida.utils.ics_logger import get_module_logger
from oida.utils.rate_limiter import sendto

logger = get_module_logger(__name__)


def broadcast_probe_scan(
    scanner,
    *,
    label: str,
    port: int,
    create_socket: Callable,
    broadcast_addresses: Callable[[str, Optional[str]], List[str]],
    recv_size: int = 4096,
    noun: str = "device",
) -> Dict[str, DiscoveredDevice]:
    """Broadcast ``scanner.DISCOVERY_PROBE`` to ``port`` and collect replies.

    Replies go through ``scanner._parse_response(data, ip)``; the first parsed
    reply per IP lands in ``scanner.discovered_devices`` under its lock.
    """
    sock = None
    try:
        sock = create_socket(scanner.interface, timeout=0.5, broadcast=True)

        addrs = broadcast_addresses(scanner.interface, scanner.subnet)
        for i, addr in enumerate(addrs):
            sendto(sock, scanner.DISCOVERY_PROBE, (addr, port))
            logger.debug(f"{label}: Sent discovery to {addr}:{port}")
            # Small delay between broadcasts
            if i < len(addrs) - 1:
                time.sleep(0.1)

        start_time = time.time()
        seen_ips: Set[str] = set()
        while time.time() - start_time < scanner.timeout:
            try:
                data, peer = sock.recvfrom(recv_size)
                ip = peer[0]
                if ip in seen_ips:
                    continue
                device = scanner._parse_response(data, ip)
                if device:
                    seen_ips.add(ip)
                    with scanner._lock:
                        scanner.discovered_devices[ip] = device
                        logger.debug(f"{label}: Found {noun} at {ip}")
            except TimeoutError:
                continue
            except OSError as e:
                logger.debug(f"{label} socket error: {e}")

        logger.info(f"{label} found {len(scanner.discovered_devices)} {noun}s")

    except OSError as e:
        logger.warning(f"{label} discovery socket error: {e}")
    except Exception as e:
        logger.warning(f"{label} discovery failed: {e}")
    finally:
        if sock:
            try:
                sock.close()
            except OSError as e:
                logger.debug(f"sock.close(): {e}")

    return scanner.discovered_devices
