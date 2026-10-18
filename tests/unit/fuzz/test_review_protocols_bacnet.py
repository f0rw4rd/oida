"""Regression tests for the code-review findings on the BACnet fuzzer:

1. Confirmed-request APDU header must be 4 octets ([type/flags][max-segs/
   max-resp][invoke-id][service-choice]), not 3, so the service actually
   dispatched matches the one the request claims to test.
2. enable_write must gate every state-changing confirmed service (and
   default to False) -- including inside BACnet_Quick_Coverage's service
   sweep and the AtomicFile_Payload read/write Group, not just the named
   BACnet_Write_Operations/BACnet_Device_Control requests.
3. Reinitialize_With_Password must require enable_reinit, not just
   enable_auth -- it can reboot the device regardless of password.

These assert on the RENDERED BYTES of the real boofuzz Request objects
produced by the BACnet fuzzer, never on source text.
"""

from __future__ import annotations

import pytest

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from oida.fuzz.protocols.bacnet import BACnetServiceCodes


def _make_fuzzer(**protocol_options):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=47808,
        protocol_type=ProtocolType.UDP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options = protocol_options
    return PROTOCOL_FUZZERS["bacnet"](config=config, connection_factory=MockConnectionFactory())


def _nodes(fz):
    return {n.name: n for n in fz.session.nodes.values() if hasattr(n, "render")}


def _apdu_octets(data: bytes) -> bytes:
    """Return the 4 confirmed-request APDU octets following BVLC(4)+NPDU(2)."""
    return data[6:10]


# ---------------------------------------------------------------------------
# Finding 1: 4-octet confirmed-request APDU header.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "req_name,expected_service",
    [
        ("BACnet_Write_Property", BACnetServiceCodes.WRITE_PROPERTY),
        ("BACnet_Write_Property_Multiple", BACnetServiceCodes.WRITE_PROPERTY_MULTIPLE),
        ("BACnet_Reinitialize_Device", BACnetServiceCodes.REINITIALIZE_DEVICE),
        ("BACnet_Get_Alarm_Summary", BACnetServiceCodes.GET_ALARM_SUMMARY),
        ("BACnet_Get_Event_Information", BACnetServiceCodes.GET_EVENT_INFORMATION),
        (
            "BACnet_Confirmed_Event_Notification",
            BACnetServiceCodes.CONFIRMED_EVENT_NOTIFICATION,
        ),
        ("BACnet_Authenticate", BACnetServiceCodes.AUTHENTICATE),
        ("BACnet_Request_Key", BACnetServiceCodes.REQUEST_KEY),
    ],
)
def test_confirmed_request_service_choice_decodes_correctly(req_name, expected_service):
    """Octet 3 of the confirmed-request APDU (after type/flags, max-segs,
    invoke-id) must be the service this request is named after. Before the
    fix, these requests only wrote 3 octets, so octet 3 was actually the
    first payload tag byte -- e.g. WriteProperty decoded as ReadProperty."""
    fz = _make_fuzzer(enable_write=True, enable_reinit=True, enable_auth=True)
    request = _nodes(fz)[req_name]
    data = request.render()
    octets = _apdu_octets(data)
    assert octets[0] == 0x00, f"{req_name}: APDU type/flags octet is {octets[0]:#x}"
    assert octets[3] == expected_service, (
        f"{req_name}: service-choice octet is {octets[3]:#x}, expected "
        f"{expected_service:#x} ({octets.hex()})"
    )


def test_reinitialize_with_password_service_choice_decodes_correctly():
    request = _nodes(_make_fuzzer(enable_auth=True, enable_reinit=True))[
        "BACnet_Reinitialize_With_Password"
    ]
    octets = _apdu_octets(request.render())
    assert octets[3] == BACnetServiceCodes.REINITIALIZE_DEVICE, octets.hex()


def test_dcc_with_password_service_choice_decodes_correctly():
    # DCC_With_Password is state-changing and requires enable_write, same as
    # the plain DeviceCommunicationControl request.
    request = _nodes(_make_fuzzer(enable_auth=True, enable_write=True))["BACnet_DCC_With_Password"]
    octets = _apdu_octets(request.render())
    assert octets[3] == BACnetServiceCodes.DEVICE_COMMUNICATION_CONTROL, octets.hex()


def test_quick_coverage_default_service_is_read_property():
    """BACnet_Quick_Coverage's default (unmutated) render must dispatch
    ReadProperty, matching its own Object_ID/Property tag payload."""
    request = _nodes(_make_fuzzer())["BACnet_Quick_Coverage"]
    octets = _apdu_octets(request.render())
    assert octets[3] == BACnetServiceCodes.READ_PROPERTY, octets.hex()


# ---------------------------------------------------------------------------
# Finding 2: enable_write must gate every write-capable confirmed service,
# and default to False.
# ---------------------------------------------------------------------------


def test_enable_write_defaults_to_false():
    assert PROTOCOL_FUZZERS["bacnet"].PROTOCOL_OPTIONS["enable_write"]["default"] is False


@pytest.mark.parametrize(
    "req_name",
    [
        "BACnet_Write_Property",
        "BACnet_Write_Property_Multiple",
        "BACnet_Device_Communication_Control",
        "BACnet_Time_Synchronization",
    ],
)
def test_write_capable_requests_absent_without_enable_write(req_name):
    """With enable_write left at its default, no write-capable confirmed
    service may reach the wire -- these requests must not even be
    connected to the session."""
    nodes = _nodes(_make_fuzzer(enable_reinit=True, enable_auth=True))
    assert req_name not in nodes, f"{req_name} connected without enable_write=True"


@pytest.mark.parametrize(
    "req_name",
    [
        "BACnet_Write_Property",
        "BACnet_Write_Property_Multiple",
        "BACnet_Device_Communication_Control",
        "BACnet_Time_Synchronization",
    ],
)
def test_write_capable_requests_present_with_enable_write(req_name):
    nodes = _nodes(_make_fuzzer(enable_write=True))
    assert req_name in nodes, f"{req_name} missing with enable_write=True"


def test_quick_coverage_sweep_excludes_destructive_services_by_default():
    """BACnet_Quick_Coverage's service sweep is the baseline, always-on
    Phase 1 request. Once the 4-octet framing is correct (finding 1), its
    Group must not include write/reboot/create/delete service codes unless
    enable_write (and enable_reinit, for ReinitializeDevice) is set."""
    request = _nodes(_make_fuzzer())["BACnet_Quick_Coverage"]
    destructive_codes = {
        BACnetServiceCodes.WRITE_PROPERTY,
        BACnetServiceCodes.WRITE_PROPERTY_MULTIPLE,
        BACnetServiceCodes.DEVICE_COMMUNICATION_CONTROL,
        BACnetServiceCodes.REINITIALIZE_DEVICE,
        BACnetServiceCodes.CREATE_OBJECT,
        BACnetServiceCodes.DELETE_OBJECT,
        BACnetServiceCodes.ATOMIC_WRITE_FILE,
    }

    seen_codes = set()
    group = next(p for p in request.walk() if getattr(p, "name", None) == "Service_Choice")
    seen_codes.add(group.render()[-1])
    for mutation_list in group.get_mutations():
        from boofuzz.mutation_context import MutationContext

        data = group.render(mutation_context=MutationContext(mutation_list))
        seen_codes.add(data[-1])

    hit = seen_codes & destructive_codes
    assert not hit, f"Quick_Coverage swept destructive service codes without enable_write: {hit}"


def test_quick_coverage_sweep_includes_destructive_services_with_enable_write():
    request = _nodes(_make_fuzzer(enable_write=True, enable_reinit=True))["BACnet_Quick_Coverage"]
    group = next(p for p in request.walk() if getattr(p, "name", None) == "Service_Choice")

    seen_codes = {group.render()[-1]}
    for mutation_list in group.get_mutations():
        from boofuzz.mutation_context import MutationContext

        data = group.render(mutation_context=MutationContext(mutation_list))
        seen_codes.add(data[-1])

    assert BACnetServiceCodes.WRITE_PROPERTY in seen_codes
    assert BACnetServiceCodes.REINITIALIZE_DEVICE in seen_codes


def test_atomic_file_payload_excludes_write_file_by_default():
    """AtomicFile_Payload cycles AtomicReadFile/AtomicWriteFile in one
    Group; AtomicWriteFile actually writes to the device and must not be
    reachable without enable_write."""
    request = _nodes(_make_fuzzer())["BACnet_AtomicFile_Payload"]
    group = next(p for p in request.walk() if getattr(p, "name", None) == "AtomicFile_Service")
    codes = {group.render()[0]}
    for mutation_list in group.get_mutations():
        from boofuzz.mutation_context import MutationContext

        codes.add(group.render(mutation_context=MutationContext(mutation_list))[0])
    assert codes == {BACnetServiceCodes.ATOMIC_READ_FILE}


def test_atomic_file_payload_includes_write_file_with_enable_write():
    request = _nodes(_make_fuzzer(enable_write=True))["BACnet_AtomicFile_Payload"]
    group = next(p for p in request.walk() if getattr(p, "name", None) == "AtomicFile_Service")
    codes = {group.render()[0]}
    for mutation_list in group.get_mutations():
        from boofuzz.mutation_context import MutationContext

        codes.add(group.render(mutation_context=MutationContext(mutation_list))[0])
    assert BACnetServiceCodes.ATOMIC_WRITE_FILE in codes


# ---------------------------------------------------------------------------
# Finding 3: Reinitialize_With_Password must require enable_reinit.
# ---------------------------------------------------------------------------


def test_reinitialize_with_password_requires_enable_reinit():
    # enable_write is set so DCC_With_Password (gated separately on
    # enable_write, see Finding 2) is present to check it is unaffected by
    # this reinit-specific gate.
    nodes = _nodes(_make_fuzzer(enable_auth=True, enable_reinit=False, enable_write=True))
    assert "BACnet_Reinitialize_With_Password" not in nodes, (
        "ReinitializeDevice-with-password connected under enable_auth alone, "
        "without the operator opting in to enable_reinit"
    )
    assert "BACnet_DCC_With_Password" in nodes  # unaffected by this gate


def test_reinitialize_with_password_connects_with_both_flags():
    nodes = _nodes(_make_fuzzer(enable_auth=True, enable_reinit=True))
    assert "BACnet_Reinitialize_With_Password" in nodes
