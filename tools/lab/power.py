"""Power outlets (Shelly plugs): status, switch, cycle with lock and cooldown.

Every outlet may feed several devices, so ``off`` and ``cycle`` require
``confirm=True`` and the CLI lists what goes down. One lock file per outlet
serializes cycles across processes (pytest-xdist workers, two shells); the
cooldown stops a test loop from hammering the relay.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from tools.lab.errors import LabError

if TYPE_CHECKING:
    from tools.lab.health import Health
    from tools.lab.lab import Device, Lab

DEFAULT_OFF_SECS = 6.0
DEFAULT_COOLDOWN = 120.0
CLOUD_MIN_INTERVAL = 1.1  # the Shelly cloud API allows about 1 request/s
RATE_LIMIT_BACKOFF = (2.0, 5.0, 10.0)  # HTTP 429 retries; separate processes share the limit
SWITCH_VERIFY_TRIES = 5


@dataclass(frozen=True)
class OutletState:
    on: bool | None
    watts: float | None = None


def _http(
    method: str,
    url: str,
    *,
    data: dict | None = None,
    auth: tuple[str, str] | None = None,
    digest: bool = False,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """One JSON request. Gen2 digest auth (SHA-256) needs requests: urllib lacks it."""
    if digest and auth:
        try:
            import requests
        except ImportError as e:
            raise LabError("requests missing: run `uv sync --all-extras`") from e
        try:
            r = requests.request(
                method,
                url,
                data=data,
                auth=requests.auth.HTTPDigestAuth(*auth),
                timeout=timeout,
            )
            r.raise_for_status()
            return r.json()
        except (requests.RequestException, ValueError) as e:
            raise LabError(f"{method} {url.split('?')[0]}: {e}") from None
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method=method)
    if auth:
        import base64

        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        req.add_header("Authorization", f"Basic {token}")
    try:
        for delay in RATE_LIMIT_BACKOFF:
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    return json.loads(resp.read().decode())
            except urllib.error.HTTPError as e:
                if e.code != 429:
                    raise
                time.sleep(delay)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except (urllib.error.URLError, OSError, ValueError) as e:
        # Never echo the URL query or body: the cloud API carries auth_key there.
        raise LabError(f"{method} {url.split('?')[0]}: {e}") from None


class _Backend:
    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg
        self.channel = int(cfg.get("channel", 0))

    def _need(self, *keys: str) -> None:
        missing = [k for k in keys if not self.cfg.get(k)]
        if missing:
            raise LabError(f"{self.cfg['type']} outlet needs {', '.join(missing)}")

    def _auth(self) -> tuple[str, str] | None:
        auth = self.cfg.get("auth") or {}
        if auth.get("password"):
            return auth.get("user", "admin"), auth["password"]
        return None


class ShellyCloud(_Backend):
    _last_call = 0.0

    def _post(self, path: str, fields: dict[str, Any]) -> dict[str, Any]:
        self._need("server", "device_id", "auth_key")
        wait = ShellyCloud._last_call + CLOUD_MIN_INTERVAL - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        ShellyCloud._last_call = time.monotonic()
        fields = {**fields, "id": self.cfg["device_id"], "auth_key": self.cfg["auth_key"]}
        reply = _http("POST", f"https://{self.cfg['server']}{path}", data=fields)
        if not reply.get("isok"):
            raise LabError(f"shelly cloud {path}: {reply.get('errors') or reply}")
        return reply

    def state(self) -> OutletState:
        data = self._post("/device/status", {}).get("data", {})
        status = data.get("device_status", {})
        if data.get("online") is False:
            # The cloud still answers with the last state it saw, and accepts
            # relay commands it can never deliver.
            seen = status.get("_updated") or "unknown"
            raise LabError(
                f"shelly cloud: device {self.cfg['device_id']} is offline (last seen {seen})"
            )
        return _parse_status(status, self.channel)

    def switch(self, on: bool) -> None:
        self._post("/device/relay/control", {"channel": self.channel, "turn": _turn(on)})


class ShellyGen1(_Backend):
    def _get(self, query: str = "") -> dict[str, Any]:
        self._need("host")
        return _http(
            "GET", f"http://{self.cfg['host']}/relay/{self.channel}{query}", auth=self._auth()
        )

    def state(self) -> OutletState:
        relay = self._get()
        return OutletState(relay.get("ison"), relay.get("power"))

    def switch(self, on: bool) -> None:
        self._get(f"?turn={_turn(on)}")


class ShellyGen2(_Backend):
    def _rpc(self, method: str, **params: Any) -> dict[str, Any]:
        self._need("host")
        query = urllib.parse.urlencode({"id": self.channel, **params})
        url = f"http://{self.cfg['host']}/rpc/{method}?{query}"
        return _http("GET", url, auth=self._auth(), digest=True)

    def state(self) -> OutletState:
        status = self._rpc("Switch.GetStatus")
        return OutletState(status.get("output"), status.get("apower"))

    def switch(self, on: bool) -> None:
        self._rpc("Switch.Set", on=str(on).lower())


BACKENDS = {"shelly-cloud": ShellyCloud, "shelly-gen1": ShellyGen1, "shelly-gen2": ShellyGen2}


def _turn(on: bool) -> str:
    return "on" if on else "off"


def _parse_status(status: dict[str, Any], channel: int) -> OutletState:
    """Cloud status for Gen2+ (``switch:N``) and Gen1 (``relays``/``meters``)."""
    switch = status.get(f"switch:{channel}")
    if isinstance(switch, dict):
        return OutletState(switch.get("output"), switch.get("apower"))
    relays = status.get("relays") or []
    meters = status.get("meters") or []
    on = relays[channel].get("ison") if channel < len(relays) else None
    watts = meters[channel].get("power") if channel < len(meters) else None
    return OutletState(on, watts)


def _state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state"
    path = Path(base) / "oida-lab"
    path.mkdir(parents=True, exist_ok=True)
    return path


class Outlet:
    def __init__(self, name: str, cfg: dict[str, Any], lab: Lab):
        self.name = name
        self.cfg = cfg
        self.lab = lab
        self.backend = BACKENDS[cfg["type"]](cfg)
        self.cooldown = float(cfg.get("cooldown", DEFAULT_COOLDOWN))
        self.off_secs = float(cfg.get("off_secs", DEFAULT_OFF_SECS))

    def __repr__(self) -> str:
        return f"Outlet({self.name!r}, {self.cfg['type']})"

    @property
    def devices(self) -> list[Device]:
        """Every device this outlet powers: all of them go down on a cycle."""
        return [d for d in self.lab.all_devices if d.outlet is self]

    def status(self) -> OutletState:
        return self.backend.state()

    def on(self) -> None:
        self._switch(True)

    def off(self, *, confirm: bool = False) -> None:
        self._require_confirm("off", confirm)
        with self.lock():
            self._switch(False)

    def _switch(self, on: bool) -> None:
        """Switch and confirm the relay moved: a command that was accepted but
        never delivered must not pass for a power cycle."""
        self.backend.state()  # raises for an unreachable or offline plug
        self.backend.switch(on)
        for _ in range(SWITCH_VERIFY_TRIES):
            if self.backend.state().on is on:
                return
            time.sleep(1.0)
        raise LabError(f"{self.name} accepted turn {_turn(on)} but did not switch")

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        """Exclusive across processes; blocks while another cycle runs."""
        with open(_state_dir() / f"{self.name}.lock", "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def last_cycle(self) -> float | None:
        try:
            return float((_state_dir() / f"{self.name}.last").read_text())
        except (FileNotFoundError, ValueError):
            return None

    def seconds_since_cycle(self) -> float | None:
        last = self.last_cycle()
        return None if last is None else time.time() - last

    def cycle(
        self, *, confirm: bool = False, force: bool = False, wait: bool = True
    ) -> list[Health]:
        """Off, pause, on; then wait for every device on the outlet.

        Refuses within the cooldown unless ``force``.
        """
        self._require_confirm("cycle", confirm)
        with self.lock():
            since = self.seconds_since_cycle()
            if not force and since is not None and since < self.cooldown:
                raise LabError(
                    f"{self.name} was cycled {since:.0f}s ago (cooldown {self.cooldown:.0f}s); "
                    "force it if you really mean to"
                )
            self._cycle_locked()
        return self.wait_devices() if wait else []

    def recover(self) -> list[Health]:
        """Cycle unless someone else just did (inside the cooldown), then wait.

        For test fixtures: N workers finding the same dead device produce one
        cycle, not N. Callers must have the user's consent to power-cycle.
        """
        with self.lock():
            since = self.seconds_since_cycle()
            if since is None or since >= self.cooldown:
                self._cycle_locked()
        return self.wait_devices()

    def wait_devices(self) -> list[Health]:
        return [d.wait_healthy() for d in self.devices if d.enabled]

    def _cycle_locked(self) -> None:
        self._switch(False)
        time.sleep(self.off_secs)
        self._switch(True)
        (_state_dir() / f"{self.name}.last").write_text(str(time.time()))

    def _require_confirm(self, action: str, confirm: bool) -> None:
        if not confirm:
            names = ", ".join(d.name for d in self.devices) or "no configured devices"
            raise LabError(
                f"{action} {self.name} powers off: {names}: needs --confirm (confirm=True)"
            )
