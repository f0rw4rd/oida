"""HTTP/SMTP health monitors must follow the fuzzer's --tls setting."""

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.http_protocol import HTTPFuzzer
from oida.fuzz.protocols.smtp import SMTPFuzzer

pytestmark = pytest.mark.core


def _monitors(cls, port, tls):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=port,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.tls_enabled = tls
    fuzzer = cls(config=config, connection_factory=MockConnectionFactory())
    return fuzzer.setup_custom_monitors()


@pytest.mark.parametrize("cls,port", [(HTTPFuzzer, 443), (SMTPFuzzer, 465)])
@pytest.mark.parametrize("tls", [True, False])
def test_monitor_uses_tls_iff_fuzzer_does(cls, port, tls):
    monitors = _monitors(cls, port, tls)
    assert len(monitors) == 1
    assert monitors[0].use_ssl is tls
