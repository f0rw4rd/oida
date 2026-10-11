"""Lab config format: parse, validate, redact, load."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from tools.lab.errors import LabError
from tools.lab.paths import config_path
from tools.lab.store import load_key, read_encrypted

VERSION = 1
HEALTH_CHECKS = {"ping", "tcp", "probe"}
POWER_TYPES = {"shelly-gen1", "shelly-gen2", "shelly-cloud"}
TOP_KEYS = {"version", "default_power", "power", "devices", "network"}
DEVICE_KEYS = {
    "host",
    "vendor",
    "model",
    "notes",
    "protocols",
    "power",
    "health",
    "boot_timeout",
    "credentials",
    "project",
    "allow_write",
    "enabled",
}

# Any value under a key matching this is hidden by `show` unless --reveal.
_SECRET_KEY = re.compile(r"pass|secret|token|key|cred|auth", re.IGNORECASE)
REDACTED = "<redacted>"


def parse(text: str | bytes) -> Any:
    try:
        import yaml
    except ImportError as e:
        raise LabError("PyYAML missing: run `uv sync --all-extras`") from e
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise LabError(f"not valid YAML: {e}") from None


def _is_port(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 65535


def _validate_device(name: str, dev: Any, power: dict) -> list[str]:
    where = f"devices.{name}"
    if not isinstance(dev, dict):
        return [f"{where}: must be a mapping"]
    errors = [f"{where}.{k}: unknown key" for k in sorted(set(dev) - DEVICE_KEYS)]
    host = dev.get("host")
    if not isinstance(host, str) or not host.strip():
        errors.append(f"{where}.host: required, a hostname or IP")
    protocols = dev.get("protocols", {})
    if not isinstance(protocols, dict):
        errors.append(f"{where}.protocols: must be a mapping")
    else:
        for proto, opts in protocols.items():
            if opts is None:
                continue
            if not isinstance(opts, dict):
                errors.append(f"{where}.protocols.{proto}: must be a mapping")
            elif "port" in opts and not _is_port(opts["port"]):
                errors.append(f"{where}.protocols.{proto}.port: must be 1-65535")
            elif opts.get("transport", "tcp") not in ("tcp", "udp"):
                errors.append(f"{where}.protocols.{proto}.transport: tcp or udp")
    if "power" in dev and dev["power"] not in power:
        errors.append(f"{where}.power: no power entry named {dev['power']!r}")
    health = dev.get("health", [])
    if not isinstance(health, list) or not set(health) <= HEALTH_CHECKS:
        errors.append(f"{where}.health: a list of {sorted(HEALTH_CHECKS)}")
    timeout = dev.get("boot_timeout", 1)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0:
        errors.append(f"{where}.boot_timeout: positive seconds")
    if not isinstance(dev.get("enabled", True), bool):
        errors.append(f"{where}.enabled: true or false")
    if not isinstance(dev.get("allow_write", False), bool):
        errors.append(f"{where}.allow_write: true or false")
    return errors


def validate(cfg: Any) -> list[str]:
    """Every problem in ``cfg`` as one line each; empty means valid."""
    if not isinstance(cfg, dict):
        return ["top level: must be a mapping"]
    errors = [f"{k}: unknown top-level key" for k in sorted(set(cfg) - TOP_KEYS)]
    if cfg.get("version") != VERSION:
        errors.append(f"version: must be {VERSION}")
    power = cfg.get("power") or {}
    if not isinstance(power, dict):
        errors.append("power: must be a mapping")
        power = {}
    for name, entry in power.items():
        if not isinstance(entry, dict) or entry.get("type") not in POWER_TYPES:
            errors.append(f"power.{name}.type: one of {sorted(POWER_TYPES)}")
    if "default_power" in cfg and cfg["default_power"] not in power:
        errors.append(f"default_power: no power entry named {cfg['default_power']!r}")
    network = cfg.get("network", {})
    if not isinstance(network, dict) or not isinstance(network.get("interface", ""), str):
        errors.append("network.interface: the lab NIC's name, e.g. enx6c6e07103af0")
    devices = cfg.get("devices")
    if not isinstance(devices, dict) or not devices:
        errors.append("devices: required, a non-empty mapping")
    else:
        for name, dev in devices.items():
            errors.extend(_validate_device(str(name), dev, power))
    return errors


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: REDACTED if _SECRET_KEY.search(str(k)) else redact(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


def load(path: Path | None = None, key: bytes | None = None) -> dict:
    """Decrypt, parse and validate the lab config, or raise LabError."""
    path = path or config_path()
    cfg = parse(read_encrypted(path, key or load_key()))
    errors = validate(cfg)
    if errors:
        raise LabError(f"{path} is invalid:\n  " + "\n  ".join(errors))
    return cfg
