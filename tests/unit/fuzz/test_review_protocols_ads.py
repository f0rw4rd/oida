"""Regression: ADS AMS/TCP connection must come from the connection factory."""

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.core.connections.tcp import RealConnectionFactory
from oida.fuzz.protocols.ads import ADSFuzzer


def _fuzzer(**kw):
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=48898, **kw)
    return ADSFuzzer(cfg, RealConnectionFactory())


def test_tcp_resilient_with_effectiveness_when_reusing_connection():
    f = _fuzzer(reuse_target_connection=True, reconnect_delay=1, max_reconnect_attempts=5)
    conn = f._create_socket()
    assert type(conn).__name__ == "ResilientTCPConnection"
    assert hasattr(conn, "effectiveness")


def test_tls_enabled_is_honoured():
    f = _fuzzer()
    f.config.tls_enabled = True
    assert "SSL" in type(f._create_socket()).__name__


def test_discovery_port_still_udp():
    f = _fuzzer()
    f.config.target_port = 48899
    assert "UDP" in type(f._create_socket()).__name__
