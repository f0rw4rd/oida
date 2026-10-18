"""HTTP2Monitor (PING liveness) is part of the default HTTP/2 monitor set."""

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections.tcp import RealConnectionFactory
from oida.fuzz.monitors import H2CSocketMonitor, HTTP2Monitor
from oida.fuzz.protocols.http2 import HTTP2Fuzzer


def _fuzzer(tls: bool) -> HTTP2Fuzzer:
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=18443,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    cfg.log_session = False
    cfg.console_output = False
    cfg.skip_pre_send_checks = True
    cfg.web_interface = False
    cfg.tls_enabled = tls
    return HTTP2Fuzzer(cfg, RealConnectionFactory())


def test_h2c_default_monitors_include_plaintext_http2_monitor():
    mons = _fuzzer(tls=False).setup_custom_monitors()
    h2 = [m for m in mons if isinstance(m, HTTP2Monitor)]
    assert len(h2) == 1
    assert h2[0].use_tls is False
    assert (h2[0].host, h2[0].port) == ("127.0.0.1", 18443)
    assert any(isinstance(m, H2CSocketMonitor) for m in mons)


def test_tls_default_monitors_include_tls_http2_monitor():
    h2 = [m for m in _fuzzer(tls=True).setup_custom_monitors() if isinstance(m, HTTP2Monitor)]
    assert len(h2) == 1
    assert h2[0].use_tls is True
