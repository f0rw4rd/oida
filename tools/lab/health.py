"""Cheap health checks: ICMP ping and TCP connect, driven by the device config."""

from __future__ import annotations

import math
import re
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass

OK, FAIL, SKIP = "ok", "fail", "skip"

_PING_TIME = re.compile(r"time[=<]([\d.]+) ?ms")


@dataclass(frozen=True)
class CheckResult:
    check: str  # "ping" | "tcp" | "probe"
    target: str  # "host" or "host:port"
    status: str  # OK | FAIL | SKIP
    detail: str = ""
    ms: float | None = None

    @property
    def ok(self) -> bool:
        return self.status == OK


@dataclass(frozen=True)
class Health:
    device: str
    results: tuple[CheckResult, ...]

    @property
    def ok(self) -> bool:
        """Healthy: nothing failed and at least one check actually passed."""
        statuses = {r.status for r in self.results}
        return FAIL not in statuses and OK in statuses

    def summary(self) -> str:
        parts = []
        for r in self.results:
            ms = f" {r.ms:.0f}ms" if r.ms is not None else ""
            detail = f" ({r.detail})" if r.detail else ""
            parts.append(f"{r.check} {r.target}: {r.status}{ms}{detail}")
        return f"{self.device}: {'UP' if self.ok else 'DOWN'}; " + "; ".join(parts)


def route_hint(host: str) -> str:
    """Name the local docker bridge a host is routed into, if any.

    The mock network (oida-test_ics-network, 172.19.0.0/16) once shadowed the
    lab subnet: pings failed although the lab was fine.
    """
    try:
        out = subprocess.run(
            ["ip", "-o", "route", "get", host], capture_output=True, text=True, timeout=2
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""
    m = re.search(r"\bdev (\S+)", out)
    if m and (m.group(1).startswith("br-") or m.group(1) == "docker0"):
        return f"routed into local docker bridge {m.group(1)}"
    return ""


def ping(host: str, timeout: float = 1.0) -> CheckResult:
    if not shutil.which("ping"):
        return CheckResult("ping", host, SKIP, "no ping binary")
    wait = str(max(1, math.ceil(timeout)))
    try:
        proc = subprocess.run(
            ["ping", "-n", "-c", "1", "-W", wait, host],
            capture_output=True,
            text=True,
            timeout=timeout + 2,
        )
    except subprocess.TimeoutExpired:
        proc = None
    if proc is not None and proc.returncode == 0:
        m = _PING_TIME.search(proc.stdout)
        return CheckResult("ping", host, OK, ms=float(m.group(1)) if m else None)
    return CheckResult("ping", host, FAIL, route_hint(host) or "no reply")


def tcp(host: str, port: int, timeout: float = 2.0) -> CheckResult:
    target = f"{host}:{port}"
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as e:
        detail = route_hint(host) or e.strerror or type(e).__name__
        return CheckResult("tcp", target, FAIL, detail)
    return CheckResult("tcp", target, OK, ms=(time.monotonic() - start) * 1000)
