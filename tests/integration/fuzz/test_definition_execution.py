"""
Tier 1: "All definitions execute" integration tests.

For each P0 protocol (Modbus, OPC UA, IEC 104, MMS, MQTT), this test:
1. Starts an in-process mock server
2. Creates a fuzzer configured against it
3. Runs a small number of mutations per request definition
4. Verifies the definition rendered and executed without crashing

This catches bugs in later request definitions that are only triggered
when boofuzz tries to render them during an actual fuzz run.
"""

import pytest

from tests.service_gate import require_import, require_service

from tests.integration.fuzz.conftest import FuzzTimeout, create_fuzzer_config, run_fuzz_with_timeout
from tests.integration.fuzz.mock_servers import (
    iec104_server,
    mms_server,
    modbus_server,
    mqtt_server,
    opcua_server,
)

pytestmark = pytest.mark.integration_fuzzers


# ============================================================================
# Helpers
# ============================================================================


def _get_request_names(protocol_name):
    """Get request definition names for a protocol without instantiating."""
    from oida.fuzz.protocols import PROTOCOL_FUZZERS

    fuzzer_class = PROTOCOL_FUZZERS.get(protocol_name)
    if not fuzzer_class:
        return []
    return [r.name for r in fuzzer_class.get_request_definitions()]


def _get_request_categories(protocol_name):
    """Map request definition name -> category for a protocol without instantiating."""
    from oida.fuzz.protocols import PROTOCOL_FUZZERS

    fuzzer_class = PROTOCOL_FUZZERS.get(protocol_name)
    if not fuzzer_class:
        return {}
    return {r.name: r.category for r in fuzzer_class.get_request_definitions()}


# Connectivity-only sanity checks: these are deliberately built from static,
# non-fuzzable fields (they exist to confirm the target speaks the protocol at
# all, not to mutate it), so they never send a mutated test case by design.
_NON_FUZZING_CATEGORIES = {"baseline", "quick"}


# ============================================================================
# Modbus
# ============================================================================

MODBUS_REQUESTS = _get_request_names("modbus")


# Definitions the Modbus fuzzer only builds when the operator opts in
# (enable_write / enable_broadcast, since 1851ffa6). The tests opt in so these
# definitions actually run; the mock/in-process servers are disposable.
_MODBUS_OPT_IN = {
    "Modbus_Write_Operations",
    "Modbus_File_Record",
    "Modbus_System_Functions",
    "Modbus_Broadcast",
}


def _modbus_protocol_options(request_name):
    if request_name in _MODBUS_OPT_IN:
        return {"enable_write": True, "enable_broadcast": True}
    return {}


class TestModbusDefinitionExecution:
    """Test that each Modbus request definition executes without error."""

    @pytest.mark.parametrize("request_name", MODBUS_REQUESTS or ["skip"], ids=lambda r: r)
    def test_definition_executes(self, request_name, fuzz_session):
        if request_name == "skip":
            pytest.skip("No Modbus request definitions found")

        boofuzz = require_import("boofuzz")  # noqa: F841
        from oida.fuzz.protocols import PROTOCOL_FUZZERS

        fuzzer_class = PROTOCOL_FUZZERS.get("modbus")
        if not fuzzer_class:
            require_service("Modbus fuzzer not available")

        with modbus_server() as server:
            config = create_fuzzer_config(
                server.host,
                server.port,
                "modbus",
                fuzz_session,
                enabled_requests=[request_name],
                protocol_options=_modbus_protocol_options(request_name),
            )
            fuzzer = None
            try:
                fuzzer = fuzzer_class(config=config)
                run_fuzz_with_timeout(fuzzer.fuzz_all, timeout_seconds=15)
            except FuzzTimeout:
                pass  # Timeout is acceptable -- we just want no crash
            except (ConnectionError, OSError):
                pass  # Connection issues are acceptable
            except ImportError as e:
                require_service(f"Missing dependency: {e}")

            if fuzzer is None:
                pytest.skip(f"Could not construct Modbus fuzzer for '{request_name}'")

            assert fuzzer.session.total_mutant_index > 0, (
                f"Modbus request definition '{request_name}' never sent a single "
                "mutated test case to the mock server"
            )


# ============================================================================
# OPC UA
# ============================================================================

OPCUA_REQUESTS = _get_request_names("opcua")
OPCUA_CATEGORIES = _get_request_categories("opcua")


class TestOPCUADefinitionExecution:
    """Test that each OPC UA request definition executes without error."""

    @pytest.mark.parametrize("request_name", OPCUA_REQUESTS or ["skip"], ids=lambda r: r)
    def test_definition_executes(self, request_name, fuzz_session):
        if request_name == "skip":
            pytest.skip("No OPC UA request definitions found")

        boofuzz = require_import("boofuzz")  # noqa: F841
        from oida.fuzz.protocols import PROTOCOL_FUZZERS

        fuzzer_class = PROTOCOL_FUZZERS.get("opcua")
        if not fuzzer_class:
            require_service("OPC UA fuzzer not available")

        with opcua_server() as server:
            config = create_fuzzer_config(
                server.host,
                server.port,
                "opcua",
                fuzz_session,
                enabled_requests=[request_name],
            )
            fuzzer = None
            try:
                fuzzer = fuzzer_class(config=config)
                run_fuzz_with_timeout(fuzzer.fuzz_all, timeout_seconds=15)
            except FuzzTimeout:
                pass
            except (ConnectionError, OSError):
                pass
            except ImportError as e:
                require_service(f"Missing dependency: {e}")
            except Exception as e:
                if "No requests specified" in str(e):
                    pytest.skip(f"Request '{request_name}' not loadable: {e}")
                raise

            if fuzzer is None:
                pytest.skip(f"Could not construct OPC UA fuzzer for '{request_name}'")

            if OPCUA_CATEGORIES.get(request_name) in _NON_FUZZING_CATEGORIES:
                return

            assert fuzzer.session.total_mutant_index > 0, (
                f"OPC UA request definition '{request_name}' never sent a single "
                "mutated test case to the mock server"
            )


# ============================================================================
# IEC 104
# ============================================================================

IEC104_REQUESTS = _get_request_names("iec104")
IEC104_CATEGORIES = _get_request_categories("iec104")


class TestIEC104DefinitionExecution:
    """Test that each IEC 104 request definition executes without error."""

    @pytest.mark.parametrize("request_name", IEC104_REQUESTS or ["skip"], ids=lambda r: r)
    def test_definition_executes(self, request_name, fuzz_session):
        if request_name == "skip":
            pytest.skip("No IEC 104 request definitions found")

        boofuzz = require_import("boofuzz")  # noqa: F841
        from oida.fuzz.protocols import PROTOCOL_FUZZERS

        fuzzer_class = PROTOCOL_FUZZERS.get("iec104")
        if not fuzzer_class:
            require_service("IEC 104 fuzzer not available")

        with iec104_server() as server:
            config = create_fuzzer_config(
                server.host,
                server.port,
                "iec104",
                fuzz_session,
                enabled_requests=[request_name],
            )
            fuzzer = None
            try:
                fuzzer = fuzzer_class(config=config)
                run_fuzz_with_timeout(fuzzer.fuzz_all, timeout_seconds=15)
            except FuzzTimeout:
                pass
            except (ConnectionError, OSError):
                pass
            except ImportError as e:
                require_service(f"Missing dependency: {e}")

            if fuzzer is None:
                pytest.skip(f"Could not construct IEC 104 fuzzer for '{request_name}'")

            if IEC104_CATEGORIES.get(request_name) in _NON_FUZZING_CATEGORIES:
                return

            assert fuzzer.session.total_mutant_index > 0, (
                f"IEC 104 request definition '{request_name}' never sent a single "
                "mutated test case to the mock server"
            )


# ============================================================================
# MMS
# ============================================================================

MMS_REQUESTS = _get_request_names("mms")


class TestMMSDefinitionExecution:
    """Test that each MMS request definition executes without error."""

    @pytest.mark.parametrize("request_name", MMS_REQUESTS or ["skip"], ids=lambda r: r)
    def test_definition_executes(self, request_name, fuzz_session):
        if request_name == "skip":
            pytest.skip("No MMS request definitions found")

        boofuzz = require_import("boofuzz")  # noqa: F841
        from oida.fuzz.protocols import PROTOCOL_FUZZERS

        fuzzer_class = PROTOCOL_FUZZERS.get("mms")
        if not fuzzer_class:
            require_service("MMS fuzzer not available")

        with mms_server() as server:
            config = create_fuzzer_config(
                server.host,
                server.port,
                "mms",
                fuzz_session,
                enabled_requests=[request_name],
                # MMS_ACSE_Auth is gated behind the enable_auth opt-in (auth/cert
                # packets are deliberately off by default). Enable it so the
                # request actually loads when it is the whitelisted one; harmless
                # for the other request_names (their whitelist excludes auth).
                # MMS_IED_* are gated behind ied_mode (e440ce14); same reasoning.
                protocol_options={"enable_auth": True, "ied_mode": True},
            )
            fuzzer = None
            try:
                fuzzer = fuzzer_class(config=config)
                run_fuzz_with_timeout(fuzzer.fuzz_all, timeout_seconds=15)
            except FuzzTimeout:
                pass
            except (ConnectionError, OSError):
                pass
            except ImportError as e:
                require_service(f"Missing dependency: {e}")

            if fuzzer is None:
                pytest.skip(f"Could not construct MMS fuzzer for '{request_name}'")

            assert fuzzer.session.total_mutant_index > 0, (
                f"MMS request definition '{request_name}' never sent a single "
                "mutated test case to the mock server"
            )


# ============================================================================
# MQTT
# ============================================================================

MQTT_REQUESTS = _get_request_names("mqtt")


class TestMQTTDefinitionExecution:
    """Test that each MQTT request definition executes without error."""

    @pytest.mark.parametrize("request_name", MQTT_REQUESTS or ["skip"], ids=lambda r: r)
    def test_definition_executes(self, request_name, fuzz_session):
        if request_name == "skip":
            pytest.skip("No MQTT request definitions found")

        boofuzz = require_import("boofuzz")  # noqa: F841
        from oida.fuzz.protocols import PROTOCOL_FUZZERS

        fuzzer_class = PROTOCOL_FUZZERS.get("mqtt")
        if not fuzzer_class:
            require_service("MQTT fuzzer not available")

        with mqtt_server() as server:
            config = create_fuzzer_config(
                server.host,
                server.port,
                "mqtt",
                fuzz_session,
                enabled_requests=[request_name],
            )
            fuzzer = None
            try:
                fuzzer = fuzzer_class(config=config)
                run_fuzz_with_timeout(fuzzer.fuzz_all, timeout_seconds=15)
            except FuzzTimeout:
                pass
            except (ConnectionError, OSError):
                pass
            except ImportError as e:
                require_service(f"Missing dependency: {e}")

            if fuzzer is None:
                pytest.skip(f"Could not construct MQTT fuzzer for '{request_name}'")

            assert fuzzer.session.total_mutant_index > 0, (
                f"MQTT request definition '{request_name}' never sent a single "
                "mutated test case to the mock server"
            )


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--timeout=120"])
