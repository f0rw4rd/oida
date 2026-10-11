"""Host side of the lab NIC: turn networkd DHCP leases into static leases.

A device that takes an address from our DHCP server (systemd-networkd's
[DHCPServer] on the lab NIC) gets that address pinned with a
[DHCPServerStaticLease] in a drop-in next to the interface's .network file, so
it keeps it for good and the pin is versioned (encrypted) in oida-lab.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.lab.errors import LabError

DROPIN_NAME = "50-static-leases.conf"
_HEADER = (
    "# Static DHCP leases for the lab NIC, written by `python -m tools.lab net pin-leases`.\n"
    "# Every device that took a dynamic lease from us is pinned to that address.\n"
)


@dataclass(frozen=True)
class Lease:
    mac: str
    address: str
    hostname: str = ""


def _address(value: Any) -> str:
    if isinstance(value, list):
        return ".".join(str(b) for b in value)
    return str(value or "")


def _mac(value: Any) -> str:
    if isinstance(value, list):
        return ":".join(f"{b:02x}" for b in value)
    return str(value or "").lower()


def _lease(entry: dict[str, Any]) -> Lease | None:
    hw = entry.get("HardwareAddress")
    if isinstance(hw, list):
        # networkd pads it to 16 bytes; the real length is a separate field.
        hw = hw[: int(entry.get("HardwareAddressLength") or 6)]
    # Static leases report an all-zero hardware address; the client id has it.
    mac = _mac(hw) if hw and any(hw) else ""
    client_id = entry.get("ClientId")
    # Ethernet client ids are type 0x01 followed by the MAC.
    if not mac and isinstance(client_id, list) and len(client_id) == 7 and client_id[0] == 1:
        mac = _mac(client_id[1:])
    address = _address(entry.get("Address"))
    if not mac or not address:
        return None
    return Lease(mac, address, str(entry.get("Hostname") or ""))


def leases_from_status(status: dict[str, Any]) -> tuple[list[Lease], list[Lease]]:
    """(dynamic, static) leases from ``networkctl --json=short status IFACE``."""
    server = status.get("DHCPServer") or {}
    dynamic = [lease for e in server.get("Leases") or [] if (lease := _lease(e))]
    static = [lease for e in server.get("StaticLeases") or [] if (lease := _lease(e))]
    return dynamic, static


def read_status(interface: str) -> dict[str, Any]:
    try:
        out = subprocess.run(
            ["networkctl", "--json=short", "status", interface],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except FileNotFoundError:
        raise LabError("networkctl not found: is systemd-networkd in use?") from None
    except subprocess.CalledProcessError as e:
        raise LabError(f"networkctl status {interface}: {e.stderr.strip()}") from None
    return json.loads(out)


def network_file(status: dict[str, Any]) -> Path:
    path = status.get("NetworkFile")
    if not path:
        raise LabError(f"{status.get('Name', 'interface')} is not managed by systemd-networkd")
    return Path(path)


_SECTION = re.compile(r"^\[DHCPServerStaticLease\]\s*$", re.MULTILINE)


def parse_dropin(text: str) -> list[Lease]:
    leases = []
    for block in _SECTION.split(text)[1:]:
        fields = dict(
            line.split("=", 1)
            for line in block.splitlines()
            if "=" in line and not line.startswith("#")
        )
        comment = next((ln[1:].strip() for ln in block.splitlines() if ln.startswith("#")), "")
        if fields.get("MACAddress") and fields.get("Address"):
            leases.append(
                Lease(fields["MACAddress"].strip().lower(), fields["Address"].strip(), comment)
            )
    return leases


def render_dropin(leases: list[Lease]) -> str:
    parts = [_HEADER]
    for lease in sorted(leases, key=lambda x: tuple(int(o) for o in x.address.split("."))):
        comment = f"# {lease.hostname}\n" if lease.hostname else ""
        parts.append(
            f"\n[DHCPServerStaticLease]\n{comment}MACAddress={lease.mac}\nAddress={lease.address}\n"
        )
    return "".join(parts)


def merge(pinned: list[Lease], dynamic: list[Lease]) -> tuple[list[Lease], list[Lease]]:
    """(all pins, newly pinned). An existing pin for a MAC is never changed."""
    known = {lease.mac for lease in pinned}
    taken = {lease.address for lease in pinned}
    new = [lease for lease in dynamic if lease.mac not in known and lease.address not in taken]
    return pinned + new, new


def _sudo(*cmd: str, stdin: str | None = None) -> None:
    try:
        subprocess.run(["sudo", *cmd], input=stdin, text=True, check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        raise LabError(f"sudo {' '.join(cmd)}: {e.stderr.strip()}") from None


def pin_leases(interface: str, *, dry_run: bool = False) -> tuple[Path, list[Lease], str]:
    """Pin every dynamic lease on ``interface``; returns (drop-in, new pins, content)."""
    status = read_status(interface)
    dropin = network_file(status).with_name(network_file(status).name + ".d") / DROPIN_NAME
    pinned = parse_dropin(dropin.read_text()) if dropin.exists() else []
    dynamic, _static = leases_from_status(status)
    leases, new = merge(pinned, dynamic)
    content = render_dropin(leases)
    if new and not dry_run:
        _sudo("mkdir", "-p", str(dropin.parent))
        _sudo("tee", str(dropin), stdin=content)
        _sudo("networkctl", "reload")
    return dropin, new, content
