"""Regression tests for monitors.registry.create_monitor."""

import logging
import socket
import threading

from oida.fuzz.monitors.registry import create_monitor


def test_agent_monitor_uses_agent_port_not_fuzz_target_port():
    """-M agent passes the fuzzed port; the agent monitor must still dial its own port."""
    m = create_monitor("agent", "127.0.0.1", port=8080)
    assert m is not None
    assert m.port == 5555


def test_agent_monitor_does_not_probe_fuzzed_service():
    """A healthy fuzzed service must never receive the agent HELLO handshake."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    received = []

    def serve():
        srv.settimeout(1.0)
        try:
            c, _ = srv.accept()
            c.settimeout(0.5)
            try:
                received.append(c.recv(64))
            except OSError:
                pass
            c.close()
        except OSError:
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    m = create_monitor("agent", "127.0.0.1", port=srv.getsockname()[1])
    m._check_alive_once()
    t.join(3)
    srv.close()
    assert received == []


def test_script_monitor_by_name_warns_why(caplog):
    with caplog.at_level(logging.WARNING):
        assert create_monitor("script", "127.0.0.1", port=80) is None
    assert any("--script-monitor-command" in r.getMessage() for r in caplog.records)


def test_h2c_without_port_warns(caplog):
    with caplog.at_level(logging.WARNING):
        assert create_monitor("h2c", "127.0.0.1") is None
    assert any("h2c" in r.getMessage() for r in caplog.records)


def test_create_monitor_forwards_tls_to_ssl_capable_monitors():
    """-M http|ftp|smtp against a TLS target must probe with TLS, not plaintext."""
    for name in ("http", "ftp", "smtp"):
        on = create_monitor(name, host="127.0.0.1", port=8443, tls=True)
        off = create_monitor(name, host="127.0.0.1", port=8443, tls=False)
        default = create_monitor(name, host="127.0.0.1", port=8443)
        assert on is not None and on.use_ssl is True, name
        assert off is not None and off.use_ssl is False, name
        assert default is not None and default.use_ssl is False, name


def test_base_fuzzer_forwards_config_tls_enabled_to_create_monitor():
    """_create_monitors_from_config passes config.tls_enabled through."""
    from types import SimpleNamespace
    from unittest.mock import patch

    from oida.fuzz.core.base_fuzzer import BaseFuzzer

    seen = {}

    def fake(**kw):
        seen.update(kw)
        return None

    cfg = SimpleNamespace(
        monitor_host=None,
        target_ip="127.0.0.1",
        target_port=443,
        monitor_interface=None,
        protocol_options={},
        monitor_mac=None,
        tls_enabled=True,
    )
    fuzzer = SimpleNamespace(config=cfg, log=logging.getLogger("t"))
    mc = SimpleNamespace(monitors=[SimpleNamespace(name="http", interval=None)])
    with patch("oida.fuzz.core.base_fuzzer.create_monitor", side_effect=fake):
        BaseFuzzer._create_monitors_from_config(fuzzer, mc)
    assert seen["tls"] is True
