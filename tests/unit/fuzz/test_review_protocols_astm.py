"""Regression tests for the ASTM fuzzer review findings (bytes on the wire)."""

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.astm import DEFAULT_PORT, ASTMFuzzer, astm_checksum

pytestmark = pytest.mark.core

CHECKED = [
    "ASTM_Oversized_Record",
    "ASTM_Delimiter_Injection",
    "ASTM_Frame_Number_Boundary",
    "ASTM_Record_Type_Boundary",
]


def _build(**overrides):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=DEFAULT_PORT,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    for key, value in overrides.items():
        setattr(config, key, value)
    return ASTMFuzzer(config=config, connection_factory=MockConnectionFactory())


def _node(fuzzer, name):
    return next(n for n in fuzzer.session.nodes.values() if n.name == name)


def _renders(node):
    """Default render plus the render of every mutation."""
    yield node.render()
    for mutation in node.get_mutations():
        ctx = MutationContext(message_path=[], mutations={m.qualified_name: m for m in mutation})
        yield node.render(mutation_context=ctx)


@pytest.mark.parametrize("name", CHECKED)
def test_record_layer_requests_carry_valid_checksum_per_mutation(name):
    """The checksum is recomputed per mutation so frames reach the record parser."""
    node = _node(_build(), name)
    checked = 0
    for data in _renders(node):
        # The ETX that closes the frame is the last one before the 2-char checksum + CRLF.
        assert data.startswith(b"\x05\x02") and data.endswith(b"\r\n\x04")
        frame = data[1:-1]  # drop ENQ / EOT link bytes
        body, cs = frame[1:-4], frame[-4:-2]
        # Injected-ETX mutations embed a fake ETX inside the field, still inside the body.
        assert cs == astm_checksum(body), data[:40]
        checked += 1
    assert checked > 5


def test_socket_comes_from_connection_factory():
    """_create_socket delegates to the injected factory (TLS, reconnect, mocks)."""

    class Spy:
        def __init__(self):
            self.configs = []

        def create_connection(self, config):
            self.configs.append(config)
            return object()

    config = _build(target_port=None).config
    assert config.target_port == DEFAULT_PORT
    config.tls_enabled = True
    spy = Spy()
    fuzzer = ASTMFuzzer(config=config, connection_factory=spy)
    spy.configs.clear()
    fuzzer._create_socket()
    assert spy.configs == [config]


def _strict_receiver(data: bytes) -> str:
    """Minimal E1381 receiver: idle until ENQ, frame 1, CR before ETX, valid checksum."""
    if not data.startswith(b"\x05"):
        return "dropped: no ENQ"
    rest = data[1:]
    if rest[:1] != b"\x02":
        return "no STX"
    if rest[1:2] != b"1":
        return "nak: frame number"
    etx = rest.find(b"\x03")
    if etx < 0 or rest[etx - 1 : etx] != b"\r":
        return "nak: no CR before ETX"
    if rest[etx + 1 : etx + 3] != astm_checksum(rest[1 : etx + 1]):
        return "nak: checksum"
    return "parsed"


@pytest.mark.parametrize(
    "name",
    [
        "ASTM_Baseline",
        "ASTM_Oversized_Record",
        "ASTM_Delimiter_Injection",
        "ASTM_Record_Type_Boundary",
        "ASTM_Missing_Terminator",
    ],
)
def test_default_frames_pass_strict_link_layer(name):
    """ENQ handshake, frame 1 and CR-terminated text so the record parser is reached."""
    node = _node(_build(), name)
    data = node.render()
    if name == "ASTM_Missing_Terminator":
        # Truncated on purpose; only the link-layer prefix must be conformant.
        assert data.startswith(b"\x05\x021H|") and b"\r" in data
        return
    assert _strict_receiver(data) == "parsed"
