"""Unit tests for the lab facade (tools.lab.Lab / Device) and health checks."""

import socket

import pytest

pytest.importorskip("yaml")

from tools.lab import Lab, LabError  # noqa: E402
from tools.lab import health as checks  # noqa: E402
from tools.lab.health import FAIL, OK, SKIP, CheckResult, Health  # noqa: E402


@pytest.fixture
def listener():
    """A bound, listening localhost TCP port; yields the port."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        yield s.getsockname()[1]


def _closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _lab(**device):
    dev = {"host": "127.0.0.1", **device}
    return Lab({"version": 1, "devices": {"plc": dev}})


def test_port_explicit_default_and_unknown():
    plc = _lab(protocols={"modbus": {"port": 5020}, "s7": None, "custom": {}}).device("plc")
    assert plc.port("modbus") == 5020
    assert plc.port("s7") == 102
    assert plc.target("s7") == ("127.0.0.1", 102)
    with pytest.raises(LabError, match="no default port"):
        plc.port("custom")
    with pytest.raises(LabError, match="no protocol 'bacnet'"):
        plc.port("bacnet")


def test_transport_and_tcp_ports_skip_udp():
    plc = _lab(
        protocols={"bacnet": None, "modbus": None, "s7": None, "x": {"port": 9, "transport": "udp"}}
    ).device("plc")
    assert plc.transport("bacnet") == "udp"
    assert plc.tcp_ports() == [102, 502]


def test_option_and_device_fields():
    plc = _lab(
        protocols={"modbus": {"unit_id": 3}}, credentials={"user": "u"}, allow_write=True
    ).device("plc")
    assert plc.option("modbus", "unit_id", 1) == 3
    assert plc.option("modbus", "missing", 7) == 7
    assert plc.credentials == {"user": "u"}
    assert plc.allow_write is True
    assert plc.boot_timeout == 120


def test_unknown_device_lists_known():
    with pytest.raises(LabError, match=r"have \['plc'\]"):
        _lab().device("nope")


def test_tcp_check_open_and_closed(listener):
    assert checks.tcp("127.0.0.1", listener).status == OK
    closed = checks.tcp("127.0.0.1", _closed_port(), timeout=1)
    assert closed.status == FAIL
    assert closed.detail


def test_ping_localhost():
    result = checks.ping("127.0.0.1")
    if result.status == SKIP:
        pytest.skip(result.detail)
    assert result.status == OK


def test_device_health_uses_tcp_ports(listener, monkeypatch):
    monkeypatch.setattr(checks, "ping", lambda host, timeout: CheckResult("ping", host, OK))
    plc = _lab(protocols={"modbus": {"port": listener}}).device("plc")
    health = plc.health()
    assert health.ok
    assert [r.check for r in health.results] == ["ping", "tcp"]


def test_device_down_when_any_check_fails(monkeypatch):
    monkeypatch.setattr(checks, "ping", lambda host, timeout: CheckResult("ping", host, OK))
    plc = _lab(protocols={"modbus": {"port": _closed_port()}}).device("plc")
    health = plc.health(timeout=1)
    assert not health.ok
    with pytest.raises(LabError, match="plc: DOWN"):
        plc.require_healthy()


def test_udp_only_device_reports_tcp_skip(monkeypatch):
    monkeypatch.setattr(checks, "ping", lambda host, timeout: CheckResult("ping", host, OK))
    health = _lab(protocols={"bacnet": None}).device("plc").health()
    assert health.ok
    assert health.results[1] == CheckResult("tcp", "127.0.0.1", SKIP, "no TCP protocols")


def test_all_skipped_is_not_healthy():
    assert not Health("d", (CheckResult("probe", "h", SKIP),)).ok


def test_wait_healthy_polls_until_up(monkeypatch):
    plc = _lab(protocols={"modbus": None}).device("plc")
    answers = iter([FAIL, FAIL, OK])
    monkeypatch.setattr(
        type(plc),
        "health",
        lambda self, timeout=2.0: Health("plc", (CheckResult("tcp", "h", next(answers)),)),
    )
    monkeypatch.setattr("time.sleep", lambda _s: None)
    assert plc.wait_healthy(timeout=60).ok


def test_route_hint_names_docker_bridge(monkeypatch):
    class Proc:
        stdout = "172.19.12.10 dev br-64e1bdf9aa04 src 172.19.0.1 uid 1000\n"

    monkeypatch.setattr(checks.subprocess, "run", lambda *a, **k: Proc())
    assert checks.route_hint("172.19.12.10") == "routed into local docker bridge br-64e1bdf9aa04"


def test_route_hint_silent_for_normal_route(monkeypatch):
    class Proc:
        stdout = "10.0.0.5 via 192.168.122.1 dev enp9s0 src 192.168.122.10\n"

    monkeypatch.setattr(checks.subprocess, "run", lambda *a, **k: Proc())
    assert checks.route_hint("10.0.0.5") == ""


def test_lab_health_skips_disabled_devices_unless_named(monkeypatch):
    monkeypatch.setattr(checks, "ping", lambda host, timeout: CheckResult("ping", host, OK))
    lab = Lab(
        {
            "version": 1,
            "devices": {
                "on": {"host": "127.0.0.1", "protocols": {"bacnet": None}},
                "off": {"host": "127.0.0.1", "protocols": {"bacnet": None}, "enabled": False},
            },
        }
    )
    assert [h.device for h in lab.health()] == ["on"]
    assert [h.device for h in lab.health(["off"])] == ["off"]
    assert lab.device("off").enabled is False
