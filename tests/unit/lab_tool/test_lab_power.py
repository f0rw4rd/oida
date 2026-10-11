"""Unit tests for lab power outlets (tools/lab/power.py), HTTP mocked."""

import pytest

from tools.lab import Lab, LabError
from tools.lab import power
from tools.lab.health import OK, CheckResult, Health
from tools.lab.power import OutletState, _parse_status

SECRET = "sekrit-auth-key-123"


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(power.time, "sleep", lambda _s: None)
    monkeypatch.setattr(power.ShellyCloud, "_last_call", 0.0)


@pytest.fixture
def calls(monkeypatch):
    """Record every HTTP call; reply like a Shelly would."""
    seen = []

    def fake(method, url, *, data=None, auth=None, digest=False, timeout=15.0):
        seen.append({"method": method, "url": url, "data": data, "auth": auth, "digest": digest})
        if url.endswith("/device/status"):
            return {
                "isok": True,
                "data": {"device_status": {"switch:0": {"output": True, "apower": 12.5}}},
            }
        if "/rpc/Switch.GetStatus" in url:
            return {"output": False, "apower": 0.0}
        if url.startswith("http://") and "/relay/" in url and "turn=" not in url:
            return {"ison": True, "power": 3.0}
        return {"isok": True}

    monkeypatch.setattr(power, "_http", fake)
    return seen


def _lab(outlet_cfg, **extra_devices):
    devices = {"plc": {"host": "127.0.0.1", "power": "p"}, **extra_devices}
    return Lab({"version": 1, "power": {"p": outlet_cfg}, "devices": devices})


CLOUD = {"type": "shelly-cloud", "server": "s.example", "device_id": "dev1", "auth_key": SECRET}


@pytest.fixture
def healthy(monkeypatch):
    monkeypatch.setattr(
        "tools.lab.lab.Device.wait_healthy",
        lambda self, timeout=None, interval=5.0: Health(self.name, (CheckResult("tcp", "h", OK),)),
    )


def _turns(calls):
    return [c["data"]["turn"] for c in calls if c["url"].endswith("/relay/control")]


# --- status parsing / backends ---


def test_parse_status_gen2_and_gen1():
    assert _parse_status({"switch:0": {"output": False, "apower": 0}}, 0) == OutletState(False, 0)
    gen1 = {"relays": [{"ison": True}], "meters": [{"power": 7.5}]}
    assert _parse_status(gen1, 0) == OutletState(True, 7.5)
    assert _parse_status({}, 0) == OutletState(None, None)


def test_cloud_status_posts_device_id_and_key(calls):
    state = _lab(CLOUD).outlet("p").status()
    assert state == OutletState(True, 12.5)
    assert calls[0]["url"] == "https://s.example/device/status"
    assert calls[0]["data"] == {"id": "dev1", "auth_key": SECRET}


def test_cloud_not_ok_is_lab_error(monkeypatch):
    monkeypatch.setattr(power, "_http", lambda *a, **k: {"isok": False, "errors": {"x": "bad"}})
    with pytest.raises(LabError, match="bad"):
        _lab(CLOUD).outlet("p").status()


def test_cloud_missing_fields_named():
    with pytest.raises(LabError, match="needs auth_key"):
        _lab({"type": "shelly-cloud", "server": "s", "device_id": "d"}).outlet("p").status()


def test_gen1_local_urls_and_basic_auth(calls):
    outlet = _lab(
        {
            "type": "shelly-gen1",
            "host": "10.0.0.5",
            "channel": 1,
            "auth": {"user": "u", "password": "pw"},
        }
    ).outlet("p")
    assert outlet.status() == OutletState(True, 3.0)
    outlet.on()
    assert [c["url"] for c in calls] == [
        "http://10.0.0.5/relay/1",
        "http://10.0.0.5/relay/1?turn=on",
    ]
    assert calls[0]["auth"] == ("u", "pw")
    assert calls[0]["digest"] is False


def test_gen2_local_rpc_with_digest(calls):
    outlet = _lab({"type": "shelly-gen2", "host": "10.0.0.6", "auth": {"password": "pw"}}).outlet(
        "p"
    )
    assert outlet.status() == OutletState(False, 0.0)
    outlet.on()
    assert calls[0]["url"] == "http://10.0.0.6/rpc/Switch.GetStatus?id=0"
    assert calls[1]["url"] == "http://10.0.0.6/rpc/Switch.Set?id=0&on=true"
    assert calls[0]["auth"] == ("admin", "pw")
    assert calls[0]["digest"] is True


def test_http_error_never_echoes_query(monkeypatch):
    def boom(req, timeout):
        raise OSError("refused")

    monkeypatch.setattr(power.urllib.request, "urlopen", boom)
    with pytest.raises(LabError) as exc:
        power._http("GET", f"http://h/x?auth_key={SECRET}")
    assert SECRET not in str(exc.value)


# --- outlet resolution ---


def test_device_outlet_explicit_default_and_none():
    lab = Lab(
        {
            "version": 1,
            "default_power": "main",
            "power": {"main": CLOUD, "p": CLOUD},
            "devices": {"a": {"host": "h", "power": "p"}, "b": {"host": "h"}},
        }
    )
    assert lab.device("a").outlet is lab.outlet("p")
    assert lab.device("b").outlet is lab.outlet("main")
    assert lab.outlet("b") is lab.outlet("main")
    assert [d.name for d in lab.outlet("main").devices] == ["b"]
    nopower = Lab({"version": 1, "devices": {"x": {"host": "h"}}})
    assert nopower.device("x").outlet is None
    with pytest.raises(LabError, match="no power outlet"):
        nopower.device("x").recover()


# --- confirm, cycle, cooldown, recover ---


def test_off_and_cycle_need_confirm_and_name_blast_radius(calls):
    outlet = _lab(CLOUD, other={"host": "h2", "power": "p"}).outlet("p")
    with pytest.raises(LabError, match="powers off: plc, other"):
        outlet.cycle()
    with pytest.raises(LabError, match="needs --confirm"):
        outlet.off()
    assert calls == []


def test_cycle_switches_off_then_on_and_waits(calls, healthy):
    results = _lab(CLOUD).outlet("p").cycle(confirm=True)
    assert _turns(calls) == ["off", "on"]
    assert [h.device for h in results] == ["plc"]


def test_cycle_inside_cooldown_refused_unless_forced(calls, healthy):
    outlet = _lab(CLOUD).outlet("p")
    outlet.cycle(confirm=True)
    with pytest.raises(LabError, match="cooldown"):
        outlet.cycle(confirm=True)
    outlet.cycle(confirm=True, force=True)
    assert _turns(calls) == ["off", "on", "off", "on"]


def test_recover_cycles_once_for_many_callers(calls, healthy):
    lab = _lab(CLOUD)
    lab.device("plc").recover()
    lab.device("plc").recover()  # a second worker inside the cooldown: waits only
    assert _turns(calls) == ["off", "on"]


def test_recover_cycles_again_after_cooldown(calls, healthy, monkeypatch):
    outlet = _lab({**CLOUD, "cooldown": 0}).outlet("p")
    outlet.recover()
    outlet.recover()
    assert _turns(calls) == ["off", "on", "off", "on"]
