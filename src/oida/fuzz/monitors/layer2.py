"""Layer-2 probe monitors: crash oracles for portless, one-way L2 fuzzers.

GOOSE / PROFINET / EtherCAT fuzzers publish raw Ethernet frames and have no TCP
port to probe. These monitors send a small, valid L2 request through an
``AF_PACKET`` socket and wait for the matching reply, so the base class can run
its usual calibration / corroboration / recovery logic over them.

Requires Linux, a real NIC and root / ``CAP_NET_RAW``. A monitor that cannot
probe must never report the target alive, so every setup problem raises
:class:`MonitorSetupError` at construction instead of degrading silently.
"""

import fcntl
import socket
import struct
import time
from typing import Optional, Tuple

from oida.fuzz.monitors.base import ProtocolMonitor

ETH_P_ARP = 0x0806
ETH_P_PROFINET = 0x8892

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
ETH_MIN_FRAME = 60  # minimum Ethernet frame without FCS

# PN-DCP constants (see oida.fuzz.protocols.profinet / oida.pcap.profinet).
PN_MCAST_IDENTIFY = "01:0e:cf:00:00:00"
DCP_FRAMEID_IDENTIFY_REQ = 0xFEFE
DCP_FRAMEID_IDENTIFY_RES = 0xFEFF  # authoritative: oida.pcap.profinet._RT_DCP_IDENTIFY_RES
DCP_SERVICE_IDENTIFY = 0x05
DCP_SERVICE_TYPE_REQUEST = 0x00
DCP_OPTION_ALL = 0xFF
DCP_SUBOPTION_ALL = 0xFF

_SIOCGIFHWADDR = 0x8927
_SIOCGIFADDR = 0x8915
_PACKET_OUTGOING = 4


class MonitorSetupError(RuntimeError):
    """The monitor cannot probe (platform, privileges, interface, target)."""


def mac_to_bytes(mac: str) -> bytes:
    """Convert ``aa:bb:cc:dd:ee:ff`` to 6 raw bytes.

    Raises :class:`MonitorSetupError` for anything that is not exactly 6 octets,
    since a short MAC would make every reply filter silently never match.
    """
    try:
        raw = bytes.fromhex(mac.replace(":", "").replace("-", ""))
    except ValueError as e:
        raise MonitorSetupError(f"Invalid MAC address {mac!r}: {e}") from e
    if len(raw) != 6:
        raise MonitorSetupError(f"Invalid MAC address {mac!r}: expected 6 octets, got {len(raw)}")
    return raw


def _ifreq(interface: str) -> bytes:
    return struct.pack("256s", interface.encode("utf-8"))


def get_interface_mac(interface: str) -> bytes:
    """Return the 6-byte hardware address of ``interface`` (SIOCGIFHWADDR)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        info = fcntl.ioctl(s.fileno(), _SIOCGIFHWADDR, _ifreq(interface))
    finally:
        s.close()
    return bytes(info[18:24])


def get_interface_ip(interface: str) -> bytes:
    """Return the 4-byte IPv4 address of ``interface`` (0.0.0.0 if unset)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        info = fcntl.ioctl(s.fileno(), _SIOCGIFADDR, _ifreq(interface))
        return bytes(info[20:24])
    except OSError:
        return b"\x00\x00\x00\x00"
    finally:
        s.close()


def _pad(frame: bytes) -> bytes:
    return frame + b"\x00" * max(0, ETH_MIN_FRAME - len(frame))


def _is_outgoing(addr: Tuple) -> bool:
    return isinstance(addr, tuple) and len(addr) > 2 and addr[2] == _PACKET_OUTGOING


class _L2ProbeMonitor(ProtocolMonitor):
    """Shared AF_PACKET plumbing: setup validation, send, filtered receive."""

    ETHERTYPE = 0

    def __init__(self, interface: Optional[str], host: str = "", **kwargs):
        # port is meaningless at L2; ProtocolMonitor still wants a value.
        kwargs.setdefault("port", 0)
        super().__init__(host=host, **kwargs)
        if not hasattr(socket, "AF_PACKET"):
            raise MonitorSetupError(
                f"{type(self).__name__} needs AF_PACKET raw sockets (Linux only); "
                "this platform has none, so the target cannot be probed"
            )
        if not interface:
            raise MonitorSetupError(f"{type(self).__name__} requires a network interface")
        self.interface = interface
        try:
            socket.if_nametoindex(interface)
        except OSError as e:
            raise MonitorSetupError(f"Network interface {interface!r} not found: {e}") from e
        self._open_socket().close()  # fail fast on missing privileges
        self.src_mac = get_interface_mac(interface)

    def _open_socket(self) -> socket.socket:
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(self.ETHERTYPE))
        except PermissionError as e:
            raise MonitorSetupError(
                f"{type(self).__name__} requires root/CAP_NET_RAW to open an AF_PACKET socket"
            ) from e
        try:
            sock.bind((self.interface, self.ETHERTYPE))
        except OSError as e:
            sock.close()
            raise MonitorSetupError(f"Cannot bind to interface {self.interface!r}: {e}") from e
        return sock

    def _build_request(self) -> bytes:
        raise NotImplementedError

    def _is_reply(self, frame: bytes) -> bool:
        raise NotImplementedError

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        name = type(self).__name__
        sock: Optional[socket.socket] = None
        try:
            sock = self._open_socket()
            sock.settimeout(self.timeout)
            request = self._build_request()
            self.logger.debug(f"{name} sending {request.hex()}")
            sock.send(request)
            deadline = time.monotonic() + self.timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                sock.settimeout(remaining)
                frame, addr = sock.recvfrom(2048)
                if _is_outgoing(addr):
                    continue  # our own frame looped back by the kernel
                if self._is_reply(frame):
                    self._set_probe_evidence("ok")
                    return True
        except TimeoutError:
            self._set_probe_evidence("timeout")
            self.logger.warning(f"{name}: no reply on {self.interface}")
            if fuzz_data_logger:
                fuzz_data_logger.log_info(f"{name}: no reply")
            return False
        except MonitorSetupError:
            raise
        except OSError as e:
            self._set_probe_evidence("timeout")
            self.logger.warning(f"{name}: probe failed: {e}")
            return False
        finally:
            if sock is not None:
                sock.close()


class ARPProbeMonitor(_L2ProbeMonitor):
    """Coarse "box is up" oracle: ARP who-has ``host``, expect an ARP reply.

    ``host`` is the target's management IPv4 (``--monitor-host``). Caveat: an
    ARP answer proves the NIC / kernel is up, not that the protocol stack is;
    a stack-only hang is a false negative (the box still answers ARP).
    """

    ETHERTYPE = ETH_P_ARP

    def __init__(self, host: str, interface: Optional[str], **kwargs):
        if not host:
            raise MonitorSetupError("ARPProbeMonitor requires a target IPv4 (host)")
        try:
            self._target_ip = socket.inet_aton(host)
        except OSError as e:
            raise MonitorSetupError(f"ARPProbeMonitor needs an IPv4 host, got {host!r}") from e
        super().__init__(interface=interface, host=host, **kwargs)
        # the base refuses a missing interface, so self.interface is set
        self.src_ip = get_interface_ip(self.interface)

    def _build_request(self) -> bytes:
        """Ethernet(ff:..:ff, src, 0x0806) + ARP(1, 0x0800, 6, 4, op=1, sha, spa, 0, tpa)."""
        eth = mac_to_bytes(BROADCAST_MAC) + self.src_mac + struct.pack(">H", ETH_P_ARP)
        arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
        arp += self.src_mac + self.src_ip + b"\x00" * 6 + self._target_ip
        return _pad(eth + arp)

    def _is_reply(self, frame: bytes) -> bool:
        if len(frame) < 42 or struct.unpack(">H", frame[12:14])[0] != ETH_P_ARP:
            return False
        opcode = struct.unpack(">H", frame[20:22])[0]
        return opcode == 2 and frame[28:32] == self._target_ip


class ProfinetDCPIdentifyMonitor(_L2ProbeMonitor):
    """PROFINET stack liveness: DCP Identify-All multicast, expect an Identify response.

    No IP needed. If ``target_mac`` is given, only replies from that MAC count;
    otherwise any PN device on the segment satisfies the probe.
    """

    ETHERTYPE = ETH_P_PROFINET

    def __init__(
        self, interface: Optional[str], target_mac: Optional[str] = None, host: str = "", **kwargs
    ):
        parsed_mac = mac_to_bytes(target_mac) if target_mac else None
        super().__init__(interface=interface, host=host or PN_MCAST_IDENTIFY, **kwargs)
        self.target_mac = parsed_mac

    def _build_request(self) -> bytes:
        """Eth(01:0e:cf:00:00:00, src, 0x8892) + FrameID FEFE + DCP Identify-All."""
        eth = mac_to_bytes(PN_MCAST_IDENTIFY) + self.src_mac + struct.pack(">H", ETH_P_PROFINET)
        dcp = struct.pack(
            ">HBBIHH",
            DCP_FRAMEID_IDENTIFY_REQ,
            DCP_SERVICE_IDENTIFY,
            DCP_SERVICE_TYPE_REQUEST,
            0x12345678,  # Xid
            0x0001,  # ResponseDelay
            4,  # DCPDataLength: one All-selector block
        )
        dcp += struct.pack(">BBH", DCP_OPTION_ALL, DCP_SUBOPTION_ALL, 0)
        return _pad(eth + dcp)

    def _is_reply(self, frame: bytes) -> bool:
        if len(frame) < 16 or struct.unpack(">H", frame[12:14])[0] != ETH_P_PROFINET:
            return False
        if struct.unpack(">H", frame[14:16])[0] != DCP_FRAMEID_IDENTIFY_RES:
            return False
        return self.target_mac is None or frame[6:12] == self.target_mac
