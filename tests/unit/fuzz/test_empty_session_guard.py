"""Empty-session guard: --enable filters that yield zero connected requests
must fail fast with a clear message, not die inside boofuzz.

#65: ``oida fuzz modbus <t> --enable Modbus_Diagnostics`` against a target
whose FC enumeration lacks 0x08 passes preflight/calibration, connects zero
requests, then boofuzz raises SullyRuntimeError("No requests specified in
session") from its mutation generator - an unhandled traceback plus
misleading "No data sent - TCP connection may have failed" warnings. The
guard in BaseFuzzer.session (added with these tests) raises ConnectionError
instead, which fuzz_cli formats as a normal failure.

The two filters stack: is_request_enabled gates the family,
_supports_function_code gates requests within it against enumeration
results. The Modbus fuzzer is the reproduction vehicle because it has both
layers; the guard lives in the base class so every fuzzer with the same
stacking gets it.
"""

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.modbus.tcp import ModbusFuzzer

pytestmark = pytest.mark.core


def _make_config(**overrides):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=502,
        protocol_type=ProtocolType.TCP,
        # enumeration must be ON: _supports_function_code returns True for
        # everything when it is off, and the FC gate never bites
        enumerate=True,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    for key, value in overrides.items():
        setattr(config, key, value)
    return config


def _build(config):
    return ModbusFuzzer(config=config, connection_factory=MockConnectionFactory())


def _capabilities_without(fc_to_drop: int) -> dict:
    """Enumeration result lacking one FC (e.g. 0x08 Diagnostics)."""
    # a plausible enumerated set: read-family FCs plus diagnostics
    fcs = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0F, 0x10}
    fcs.discard(fc_to_drop)
    return {
        "supported_fcs": fcs,
        "device_info": {"vendor": "test"},
    }


class TestEnableFamilyWithoutSupportedFC:
    def test_diagnostics_family_without_fc08_raises_clean_error(self):
        """--enable Modbus_Diagnostics on a target without FC 0x08 (#65)."""
        config = _make_config(enabled_requests=["Modbus_Diagnostics"])
        fuzzer = _build(config)
        # forge the enumeration result: preflight-free FC gate
        fuzzer.capabilities = _capabilities_without(0x08)
        with pytest.raises(ConnectionError, match=r"Nothing to fuzz"):
            _ = fuzzer.session

    def test_error_names_the_enabled_family(self):
        """The message must name what was asked, so the filter can be fixed."""
        config = _make_config(enabled_requests=["Modbus_Diagnostics"])
        fuzzer = _build(config)
        fuzzer.capabilities = _capabilities_without(0x08)
        with pytest.raises(ConnectionError, match=r"Modbus_Diagnostics"):
            _ = fuzzer.session

    def test_same_family_with_fc08_still_builds(self):
        """The guard must not fire when the family's FC is present."""
        config = _make_config(enabled_requests=["Modbus_Diagnostics"])
        fuzzer = _build(config)
        fuzzer.capabilities = _capabilities_without(0x99)  # keep 0x08 in
        session = fuzzer.session
        assert list(session.edges_from(session.root.id)), "diagnostic request expected"


class TestDisableEverything:
    def test_disabling_all_families_raises_clean_error(self):
        """Blacklist mode can empty the session too; same guard, same error."""
        everything = [d.name for d in ModbusFuzzer.get_request_definitions()]
        config = _make_config(disabled_requests=everything)
        fuzzer = _build(config)
        with pytest.raises(ConnectionError, match=r"Nothing to fuzz"):
            _ = fuzzer.session


class TestGuardMechanics:
    def test_guard_is_in_base_class(self):
        """The guard must survive on the base class, not just Modbus (#65
        asks for the base-class fix: the filter stacking exists wherever
        fuzzers gate requests on enumeration results)."""
        from oida.fuzz.core.base_fuzzer import BaseFuzzer

        assert hasattr(BaseFuzzer, "_guard_empty_session")

    def test_nonempty_session_unaffected(self):
        """Default config (no filters) must build a populated session."""
        fuzzer = _build(_make_config())
        fuzzer.capabilities = _capabilities_without(0x08)
        session = fuzzer.session
        assert list(session.edges_from(session.root.id))
