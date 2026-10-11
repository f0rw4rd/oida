"""The facade tests and the CLI use: ``Lab.load().device("m241")``."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tools.lab import health as checks
from tools.lab.config import load
from tools.lab.errors import LabError
from tools.lab.health import SKIP, CheckResult, Health
from tools.lab.power import Outlet

# Port and transport per protocol name used under a device's `protocols:`.
# A device entry overrides either with `port:` / `transport:`.
PROTOCOL_DEFAULTS: dict[str, tuple[int, str]] = {
    "ads": (48898, "tcp"),
    "bacnet": (47808, "udp"),
    "codesys": (1105, "tcp"),
    "dnp3": (20000, "tcp"),
    "ethernetip": (44818, "tcp"),
    "http": (80, "tcp"),
    "https": (443, "tcp"),
    "iec104": (2404, "tcp"),
    "knx": (3671, "udp"),
    "mms": (102, "tcp"),
    "modbus": (502, "tcp"),
    "mqtt": (1883, "tcp"),
    "opcua": (4840, "tcp"),
    "s7": (102, "tcp"),
    "snmp": (161, "udp"),
    "ssh": (22, "tcp"),
}

DEFAULT_CHECKS = ("ping", "tcp")
DEFAULT_BOOT_TIMEOUT = 120


@dataclass(frozen=True)
class Device:
    name: str
    config: dict[str, Any]
    lab: Lab = field(repr=False, compare=False)

    @property
    def host(self) -> str:
        return self.config["host"]

    @property
    def protocols(self) -> list[str]:
        return list(self.config.get("protocols") or {})

    @property
    def credentials(self) -> dict[str, Any]:
        return dict(self.config.get("credentials") or {})

    @property
    def enabled(self) -> bool:
        """False for a device that is configured but not connected right now:
        not health-checked or waited for, and its lab tests skip."""
        return bool(self.config.get("enabled", True))

    @property
    def allow_write(self) -> bool:
        return bool(self.config.get("allow_write", False))

    @property
    def boot_timeout(self) -> int:
        return int(self.config.get("boot_timeout", DEFAULT_BOOT_TIMEOUT))

    def _proto(self, proto: str) -> dict[str, Any]:
        protocols = self.config.get("protocols") or {}
        if proto not in protocols:
            raise LabError(f"{self.name} has no protocol {proto!r} (has {self.protocols})")
        return protocols[proto] or {}

    def port(self, proto: str) -> int:
        opts = self._proto(proto)
        if "port" in opts:
            return opts["port"]
        if proto not in PROTOCOL_DEFAULTS:
            raise LabError(f"{self.name}.protocols.{proto}: no default port, set port:")
        return PROTOCOL_DEFAULTS[proto][0]

    def transport(self, proto: str) -> str:
        return self._proto(proto).get("transport") or PROTOCOL_DEFAULTS.get(proto, (0, "tcp"))[1]

    def option(self, proto: str, key: str, default: Any = None) -> Any:
        """A protocol-specific setting, e.g. ``option("modbus", "unit_id", 1)``."""
        return self._proto(proto).get(key, default)

    def target(self, proto: str) -> tuple[str, int]:
        return self.host, self.port(proto)

    def tcp_ports(self) -> list[int]:
        return sorted({self.port(p) for p in self.protocols if self.transport(p) == "tcp"})

    def health(self, timeout: float = 2.0) -> Health:
        results: list[CheckResult] = []
        for check in self.config.get("health") or DEFAULT_CHECKS:
            if check == "ping":
                results.append(checks.ping(self.host, timeout))
            elif check == "tcp":
                ports = self.tcp_ports()
                if not ports:
                    results.append(CheckResult("tcp", self.host, SKIP, "no TCP protocols"))
                results.extend(checks.tcp(self.host, p, timeout) for p in ports)
            else:
                results.append(CheckResult(check, self.host, SKIP, "not implemented yet"))
        return Health(self.name, tuple(results))

    def wait_healthy(self, timeout: float | None = None, interval: float = 5.0) -> Health:
        """Poll until healthy or ``timeout`` (default: boot_timeout); last result."""
        deadline = time.monotonic() + (self.boot_timeout if timeout is None else timeout)
        while True:
            result = self.health()
            if result.ok or time.monotonic() >= deadline:
                return result
            time.sleep(interval)

    @property
    def outlet(self) -> Outlet | None:
        """The outlet feeding this device: its `power:`, else the lab default."""
        name = self.config.get("power") or self.lab.config.get("default_power")
        return self.lab.outlet(name) if name else None

    def recover(self) -> list[Health]:
        """Power-cycle this device's outlet (unless just done) and wait for it.

        Takes down every device on the same outlet. Only call with consent.
        """
        if self.outlet is None:
            raise LabError(f"{self.name} has no power outlet configured")
        return self.outlet.recover()

    def require_healthy(self) -> Health:
        result = self.health()
        if not result.ok:
            raise LabError(result.summary())
        return result


class Lab:
    def __init__(self, config: dict[str, Any]):
        self.config = config
        self._devices = {name: Device(name, dev, self) for name, dev in config["devices"].items()}
        self._outlets = {
            name: Outlet(name, cfg, self) for name, cfg in (config.get("power") or {}).items()
        }

    @classmethod
    def load(cls, path: Path | None = None, key: bytes | None = None) -> Lab:
        """Decrypt and validate the lab config (raises LabError)."""
        return cls(load(path, key))

    @property
    def devices(self) -> list[Device]:
        """The enabled devices: what health checks and power cycles wait for."""
        return [d for d in self._devices.values() if d.enabled]

    @property
    def all_devices(self) -> list[Device]:
        return list(self._devices.values())

    def has_device(self, name: str) -> bool:
        return name in self._devices

    def device(self, name: str) -> Device:
        try:
            return self._devices[name]
        except KeyError:
            raise LabError(
                f"no device {name!r} in the lab (have {sorted(self._devices)})"
            ) from None

    @property
    def outlets(self) -> list[Outlet]:
        return list(self._outlets.values())

    def outlet(self, name: str) -> Outlet:
        """An outlet by its name, or the outlet feeding the device ``name``."""
        if name in self._outlets:
            return self._outlets[name]
        if name in self._devices:
            outlet = self._devices[name].outlet
            if outlet is None:
                raise LabError(f"{name} has no power outlet configured")
            return outlet
        raise LabError(f"no outlet or device {name!r} (outlets {sorted(self._outlets)})")

    def health(self, names: list[str] | None = None) -> list[Health]:
        return [self.device(n).health() for n in names or sorted(d.name for d in self.devices)]
