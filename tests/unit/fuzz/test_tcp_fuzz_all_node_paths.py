"""Regression tests for the TCP fuzz_all node-path crash (#67).

``oida fuzz tcp`` used to abort on its first catalog entry: fuzz_all fed
boofuzz dotted sub-block paths (``TCP_Data.Data_Header`` via
``_SUBPATH_NODES``) to ``fuzz_node`` -> ``session.fuzz(name)``. But
``helpers.parse_test_case_name`` splits only on ``->``, so a dotted name is
one opaque node name, and boofuzz's graph is request-granular -- nested
blocks are children of the Request, not session nodes. The edge lookup
raises ``No edge found from __ROOT_NODE__ to TCP_Data.Data_Header`` before
anything is sent, killing the whole run on iteration one.

These tests pin the two properties the fix restores:

1. every node path fuzz_all would feed to fuzz_node must resolve as a
   real session-graph node (name present in the graph, no dot/arrow
   sub-path forms), and
2. a single request failure must not abort the remaining catalog entries.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from tests.service_gate import require_service


def _make_fuzzer(**config_overrides):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=9999,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    for key, value in config_overrides.items():
        setattr(config, key, value)
    factory = MockConnectionFactory()
    return PROTOCOL_FUZZERS["tcp"](config=config, connection_factory=factory)


def _tcp_fuzzer_class():
    fuzzer_class = PROTOCOL_FUZZERS["tcp"]
    if fuzzer_class is None:
        require_service("tcp fuzzer not available (optional dependency)")
    return fuzzer_class


def _catalog_names():
    return [entry[0] for entry in _tcp_fuzzer_class()._REQUEST_CATALOG]


def test_no_subpath_node_map_remains():
    """The dotted-path map must stay gone; its paths can never resolve."""
    fuzzer_class = _tcp_fuzzer_class()
    assert not hasattr(fuzzer_class, "_SUBPATH_NODES"), (
        "_SUBPATH_NODES returned: its dotted paths crash session.fuzz() "
        "(boofuzz cannot address a block inside a request, #67)"
    )


def test_every_fuzzed_node_path_resolves_in_session_graph():
    """Every path fuzz_all feeds to fuzz_node must be a real graph node.

    Reproduces the crash shape without a live target: take the exact names
    the loop passes to fuzz_node and walk each through
    session._path_names_to_edges([name]) - the function session.fuzz()
    uses for edge lookup, which raises for any name that is not a
    directly connected request.
    """
    names = _catalog_names()
    fuzzer = _make_fuzzer()
    session = fuzzer.session

    # boofuzz's session.fuzz(name) resolves the path via
    # _path_names_to_edges([name...]), which walks edges from the root and
    # raises "No edge found from __ROOT_NODE__ to <name>" when the name is
    # not a directly connected request. Feed it the exact names fuzz_all
    # passes to fuzz_node and require a clean edge walk for each - the same
    # lookup session.fuzz() performs, minus the network side effects.
    connected = {n.name for n in session.nodes.values()} - {session.root.name}
    unresolvable = [n for n in names if n not in connected]
    assert not unresolvable, (
        f"fuzz_all would feed unresolvable node paths to fuzz_node: "
        f"{unresolvable}; session graph connects {len(connected)} requests"
    )
    # And through the real resolver, not just name membership: this is the
    # exact code path that raised for dotted sub-block paths (#67).
    for name in names:
        session._path_names_to_edges([name])
    # Defense in depth: the pre-fix paths were dotted sub-block paths.
    dotted = [n for n in names if "." in n or "->" in n]
    assert not dotted, f"dotted/arrow sub-paths cannot resolve: {dotted}"


def test_first_request_failure_does_not_abort_rest_of_catalog():
    """One request raising in fuzz_node must not kill the remaining ones.

    The old loop had no per-node error handling, so the first bad path
    aborted the run before any later catalog request was fuzzed (#67).
    """
    names = _catalog_names()
    assert len(names) >= 3, "catalog too small to prove continuation"

    fuzzer = _make_fuzzer()
    called = []

    def fake_fuzz_node(_self, node_path):
        called.append(node_path)
        if node_path == names[0]:
            raise ValueError(f"Failed to fuzz node {node_path}: boom")

    with patch.object(type(fuzzer), "fuzz_node", autospec=True, side_effect=fake_fuzz_node):
        fuzzer.fuzz_all()

    assert called == names, (
        f"fuzz_all stopped early or skipped requests: called={called}, expected all "
        f"{len(names)} catalog entries"
    )


def test_target_unreachable_aborts_the_run():
    """A failed preflight is run-level: it must propagate, not log per request.

    The #67 per-request catch swallowed it, so ``oida fuzz tcp <t> --port 9``
    printed one "aborted" line per catalog entry and exited 0.
    """
    from oida.fuzz.core.base_fuzzer import TargetUnreachableError

    _tcp_fuzzer_class()
    fuzzer = _make_fuzzer()
    with (
        patch.object(type(fuzzer), "_preflight_check", return_value=(False, "dead")) as pre,
        patch.object(type(fuzzer), "_calibrate_timeouts"),
        pytest.raises(TargetUnreachableError, match="Target unreachable"),
    ):
        fuzzer.fuzz_all()
    assert pre.call_count == 1, "the run must stop at the first unreachable preflight"


def test_target_unreachable_is_still_a_connection_error():
    """fuzz_cli formats ConnectionError as a clean rc=1 failure."""
    from oida.fuzz.core.base_fuzzer import EmptySessionError, TargetUnreachableError

    assert issubclass(TargetUnreachableError, ConnectionError)
    assert issubclass(EmptySessionError, ConnectionError)


def test_empty_session_aborts_the_run():
    """Filters that leave nothing to fuzz must fail the run, not complete it."""
    from oida.fuzz.core.base_fuzzer import EmptySessionError

    names = _catalog_names()
    fuzzer = _make_fuzzer(disabled_requests=names)
    with (
        patch.object(type(fuzzer), "_preflight_check", return_value=(True, None)),
        patch.object(type(fuzzer), "_calibrate_timeouts"),
        pytest.raises(EmptySessionError, match="Nothing to fuzz"),
    ):
        fuzzer.fuzz_all()


def test_run_level_error_from_fuzz_node_is_not_swallowed():
    """The per-request catch must let FuzzRunAborted subclasses through."""
    from oida.fuzz.core.base_fuzzer import EmptySessionError

    names = _catalog_names()
    fuzzer = _make_fuzzer()
    called = []

    def fake_fuzz_node(_self, node_path):
        called.append(node_path)
        raise EmptySessionError("Nothing to fuzz: test")

    with (
        patch.object(type(fuzzer), "fuzz_node", autospec=True, side_effect=fake_fuzz_node),
        patch.object(type(fuzzer), "_calibrate_timeouts"),
        pytest.raises(EmptySessionError),
    ):
        fuzzer.fuzz_all()
    assert called == names[:1]


def test_fuzz_node_does_not_rewrap_the_empty_session_guard():
    """fuzz_node must keep the guard's type, not wrap it as a per-node ValueError.

    Modbus is the vehicle: its _define_protocol honours the filters, so
    disabling every family trips the base guard on first session access.
    """
    from oida.fuzz.core.base_fuzzer import EmptySessionError
    from oida.fuzz.protocols.modbus.tcp import ModbusFuzzer

    everything = [d.name for d in ModbusFuzzer.get_request_definitions()]
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=502,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.disabled_requests = everything
    fuzzer = ModbusFuzzer(config=config, connection_factory=MockConnectionFactory())
    with (
        patch.object(type(fuzzer), "_preflight_check", return_value=(True, None)),
        pytest.raises(EmptySessionError, match="Nothing to fuzz"),
    ):
        fuzzer.fuzz_node(everything[0])
