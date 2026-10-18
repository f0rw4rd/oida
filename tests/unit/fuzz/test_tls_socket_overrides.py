"""--tls must reach the data socket of protocols that override _create_socket."""

import pytest
from boofuzz import SSLSocketConnection

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.can import CANFuzzer
from oida.fuzz.protocols.hl7 import HL7Fuzzer
from oida.fuzz.protocols.opcua import OPCUAFuzzer
from oida.fuzz.protocols.smtp import SMTPFuzzer

pytestmark = pytest.mark.core


def _cfg(port, tls):
    return FuzzerConfig(target_ip="127.0.0.1", target_port=port, tls_enabled=tls)


@pytest.mark.parametrize(
    "cls,port", [(SMTPFuzzer, 465), (HL7Fuzzer, 2575), (OPCUAFuzzer, 4840), (CANFuzzer, 29536)]
)
def test_tls_enabled_builds_ssl_connection(cls, port):
    conn = cls(_cfg(port, True))._create_socket()
    assert isinstance(conn, SSLSocketConnection)


@pytest.mark.parametrize("cls,port", [(HL7Fuzzer, 2575), (OPCUAFuzzer, 4840), (CANFuzzer, 29536)])
def test_tls_disabled_stays_plain(cls, port):
    conn = cls(_cfg(port, False))._create_socket()
    assert not isinstance(conn, SSLSocketConnection)
