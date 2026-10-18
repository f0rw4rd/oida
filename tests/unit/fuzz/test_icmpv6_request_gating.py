"""
Offline tests for ICMPv6 per-request enable/disable gating.

The ICMPv6 fuzzer's _define_protocol() wraps every session.connect() in
`self.is_request_enabled("<RegisteredName>")`, so --enable / --disable (which
populate config.enabled_requests / disabled_requests) actually take effect.
These tests build the boofuzz session offline and inspect session.nodes to
verify which requests were connected, without any network I/O.
"""

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from tests.service_gate import require_service

pytestmark = pytest.mark.core


def _make_config(**overrides):
    config = FuzzerConfig(
        target_ip="::1",
        target_port=0,
        protocol_type=ProtocolType.ICMPV6,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    for key, value in overrides.items():
        setattr(config, key, value)
    return config


def _connected_names(fuzzer):
    """Names of requests actually wired into the boofuzz session."""
    session = fuzzer.session
    return {node.name for node in session.nodes.values()} - {session.root.name}


def _build(config):
    fuzzer_class = PROTOCOL_FUZZERS["icmpv6"]
    if fuzzer_class is None:
        require_service("icmpv6 fuzzer not available (optional dependency)")
    return fuzzer_class(config=config, connection_factory=MockConnectionFactory())


def test_enable_whitelists_single_request():
    """--enable ICMPv6_Echo_Request connects only that request."""
    config = _make_config(enabled_requests=["ICMPv6_Echo_Request"])
    connected = _connected_names(_build(config))

    assert connected == {"ICMPv6_Echo_Request"}


def test_disable_removes_named_request():
    """--disable ICMPv6_Smurf_Echo connects everything except that request."""
    config = _make_config(disabled_requests=["ICMPv6_Smurf_Echo"])
    connected = _connected_names(_build(config))

    assert "ICMPv6_Smurf_Echo" not in connected
    # A non-disabled request from the default run is still present.
    assert "ICMPv6_Quick_Coverage" in connected


def test_default_run_connects_everything():
    """No --enable/--disable: all advertised requests connect under default flags.

    enable_cve_tests defaults True and attack_mode defaults "normal", so every
    request in get_request_definitions() must have a backing Request that is
    wired up. This asserts advertised == connected with no phantom: every name
    in --list-requests resolves to a real connected Request and vice versa --
    except ICMPv6_Windows_IPv6_RCE (CVE-2024-38063), which is intentionally
    not connected on the default ICMPV6 socket: its patterns are real IPv6
    extension headers (hop-by-hop, destination options, fragment) that only
    reach the wire with --opt include_ethernet=true (see
    test_framed_mode_connects_cve_2024_38063 and e3f5903b).
    """
    config = _make_config()
    connected = _connected_names(_build(config))

    advertised = {d.name for d in PROTOCOL_FUZZERS["icmpv6"].get_request_definitions()}
    kernel_mode_gated = {"ICMPv6_Windows_IPv6_RCE"}

    # No advertised-but-never-built phantom (regression: ICMPv6_Hop_Limit_Boundary),
    # other than the known include_ethernet-gated CVE request.
    assert advertised - connected == kernel_mode_gated, (
        f"advertised but not connected: {advertised - connected}"
    )
    # No connected request that was never advertised.
    assert connected - advertised == set(), (
        f"connected but not advertised: {connected - advertised}"
    )
    assert connected == advertised - kernel_mode_gated


def test_framed_mode_connects_cve_2024_38063():
    """--opt include_ethernet=true connects ICMPv6_Windows_IPv6_RCE (CVE-2024-38063),
    the one request the default kernel-socket mode cannot deliver (see e3f5903b and
    test_default_run_connects_everything)."""
    config = _make_config(protocol_options={"include_ethernet": True})
    connected = _connected_names(_build(config))

    assert "ICMPv6_Windows_IPv6_RCE" in connected


def test_hop_limit_boundary_is_connected():
    """ICMPv6_Hop_Limit_Boundary is advertised AND builds/connects a real Request."""
    config = _make_config(enabled_requests=["ICMPv6_Hop_Limit_Boundary"])
    connected = _connected_names(_build(config))

    assert connected == {"ICMPv6_Hop_Limit_Boundary"}


def _sibling_name_problems(items, where):
    """Yield problems: empty names, or duplicate names among siblings.

    boofuzz qualifies names by enclosing block, so uniqueness is required
    per sibling group (request top level or one block), not globally.
    """
    names = [item.name for item in items]
    if not all(names):
        yield f"empty primitive name in {where}"
    for dup in {n for n in names if names.count(n) > 1}:
        yield f"duplicate name {dup!r} in {where}"
    for item in items:
        children = getattr(item, "stack", None)
        if children:
            yield from _sibling_name_problems(children, f"{where}/{item.name}")


@pytest.mark.parametrize(
    "options",
    [
        {},
        {"include_options": False, "mld_version": 1},
        {"include_options": True, "mld_version": 2},
    ],
)
def test_no_empty_or_duplicate_primitive_names(options):
    """Static fallbacks must carry unique non-empty names among siblings.

    boofuzz keys primitives by name inside a request; the `Static("", "")`
    fallbacks (taken when include_options is false / mld_version != 2)
    collided and silently overwrote each other.
    """
    fuzzer = _build(_make_config(protocol_options=options))
    checked = 0
    for node in fuzzer.session.nodes.values():
        if node is fuzzer.session.root:
            continue
        checked += 1
        problems = list(_sibling_name_problems(node.stack, node.name))
        assert not problems, problems
    assert checked > 0
