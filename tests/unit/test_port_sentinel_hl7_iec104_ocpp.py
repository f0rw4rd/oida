"""Port-sentinel regressions: hl7 --tls, iec104 --tls and ocpp ws://host:PORT.

Base NetworkConnection stamps args.port = default_port when -p is omitted,
erasing the None sentinel the TLS / URL-port branches key on. The effective
port must agree across args.port, results["port"] and the logger prefix.

CI-safe: runners are built with autostart=False, so nothing touches the
network.
"""

import pytest

from oida.cli import gen_cli_args
from oida.protocols.hl7 import hl7
from oida.protocols.iec104.cli_runner import iec104
from oida.protocols.ocpp import ocpp


def _build(cls, argv, host="127.0.0.1"):
    args = gen_cli_args(argv).parse_args(argv)
    return cls(args, None, host, autostart=False)


def _ports(r):
    return r.args.port, r.results["port"], r.logger.extra["port"]


@pytest.mark.parametrize(
    "cls, proto, plain, tls",
    [(hl7, "hl7", 2575, 2576), (iec104, "iec104", 2404, 19998)],
)
class TestTlsDefaultPort:
    def test_tls_without_p_uses_tls_port(self, cls, proto, plain, tls):
        r = _build(cls, [proto, "127.0.0.1", "--tls"])
        assert _ports(r) == (tls, tls, tls)

    def test_plain_default_unchanged(self, cls, proto, plain, tls):
        r = _build(cls, [proto, "127.0.0.1"])
        assert _ports(r) == (plain, plain, plain)

    def test_explicit_port_wins_under_tls(self, cls, proto, plain, tls):
        r = _build(cls, [proto, "127.0.0.1", "--tls", "-p", "1234"])
        assert _ports(r) == (1234, 1234, 1234)

    def test_explicit_port_wins_plain(self, cls, proto, plain, tls):
        r = _build(cls, [proto, "127.0.0.1", "-p", "1234"])
        assert _ports(r) == (1234, 1234, 1234)


class TestOcppUrlPort:
    def test_ws_url_port_synced(self):
        r = _build(ocpp, ["ocpp", "ws://127.0.0.1:9123/ocpp"])
        assert _ports(r) == (9123, 9123, 9123)
        assert r._target_url == "ws://127.0.0.1:9123/ocpp"

    def test_wss_url_port_synced(self):
        r = _build(ocpp, ["ocpp", "wss://127.0.0.1:8443/ocpp"])
        assert _ports(r) == (8443, 8443, 8443)

    def test_plain_default_unchanged(self):
        r = _build(ocpp, ["ocpp", "127.0.0.1"])
        assert _ports(r) == (9000, 9000, 9000)

    def test_explicit_port_without_url_port(self):
        r = _build(ocpp, ["ocpp", "127.0.0.1", "-p", "1234"])
        assert _ports(r) == (1234, 1234, 1234)
