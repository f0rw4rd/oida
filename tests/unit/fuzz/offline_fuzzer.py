"""Offline fuzzer instantiation for unit tests: no network, no tshark.

Shared by the tshark dissector validation and by tests that only need a
fuzzer's boofuzz session. Kept out of test_tshark_validation.py because
that module fails at import when tshark is missing, which took every
importer down with it in the tshark-less CI jobs.
"""

from typing import List, Tuple

import pytest
from boofuzz import Request

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from tests.service_gate import require_service

SKIP_INSTANTIATE = {
    # mutation: generic mutation engine, not a wire protocol.
    "mutation",
    # modbus_rtu: serial framing has no standard pcap encapsulation for tshark;
    # CRC correctness is guarded by the dedicated render check instead.
    "modbus_rtu",
}


def _make_config(port: int = 9999, protocol_options: dict | None = None) -> FuzzerConfig:
    """Create a FuzzerConfig for offline instantiation."""
    return FuzzerConfig(
        protocol_options=dict(protocol_options or {}),
        target_ip="127.0.0.1",
        target_port=port,
        protocol_type=ProtocolType.TCP,
        log_session=False,
        console_output=False,
        skip_pre_send_checks=True,
        web_interface=False,
    )


def _find_all_requests(session) -> List[Tuple[str, Request]]:
    """Find ALL Request nodes in a boofuzz session."""
    results = []
    for _key, node in session.nodes.items():
        if isinstance(node, Request):
            results.append((node.name, node))
    return results


def _instantiate_fuzzer(protocol_name: str, protocol_options: dict | None = None):
    """Instantiate a fuzzer, returning its session. Skips on failure."""
    if protocol_name in SKIP_INSTANTIATE:
        require_service(f"{protocol_name} requires special environment")

    cls = PROTOCOL_FUZZERS.get(protocol_name)
    if cls is None:
        require_service(f"{protocol_name} not in PROTOCOL_FUZZERS registry")

    try:
        config = _make_config(protocol_options=protocol_options)
        fuzzer = cls(config=config, connection_factory=MockConnectionFactory())
        return fuzzer.session
    except ImportError as exc:
        require_service(f"Missing dependency: {exc}")
    except Exception as exc:
        pytest.fail(f"Instantiation failed for {protocol_name}: {exc}")
