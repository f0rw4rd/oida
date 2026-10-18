"""Regression tests for round-2 review findings in oida.fuzz.protocols.mms."""

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.monitors import SocketHealthMonitor
from oida.fuzz.monitors.industrial import MMSMonitor
from oida.fuzz.protocols.mms import MMSFuzzer


def _config(**options):
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=1102, enumerate=False, calibrate=False)
    cfg.protocol_options.update(options)
    return cfg


def test_setup_custom_monitors_keeps_mms_monitor():
    """DEFAULT_MONITORS="mms:10" must survive setup_custom_monitors().

    Before the fix, setup_custom_monitors() returned only a
    SocketHealthMonitor, and base_fuzzer's monitor merge replaces (not
    extends) the monitor set whenever a protocol returns a non-empty list
    from that hook. That silently discarded the MMSMonitor built from
    DEFAULT_MONITORS, leaving only a bare TCP connect check that cannot
    distinguish a live MMS service from one that accepts connections but
    has hung or crashed.
    """
    fuzzer = MMSFuzzer(_config())
    types = [type(m) for m in fuzzer.monitor.monitors]
    assert MMSMonitor in types, (
        f"MMSMonitor missing from final monitor set: {types}; "
        "setup_custom_monitors() replaced it instead of merging"
    )
    assert SocketHealthMonitor in types


def _rendered_requests(fuzzer):
    for node in fuzzer.session.nodes.values():
        req = getattr(node, "request", node)
        name = getattr(req, "name", None)
        if name is None or name == "__ROOT_NODE__":
            continue
        yield name, req.render()


# Requests that used to write raw MMS/ASN.1 bytes directly as the first
# bytes on the wire, with no TPKT/COTP envelope in front of them.
_PREVIOUSLY_UNWRAPPED = {
    "buffer_overflow",
    "large_pdu_overflow",
    "asn1_attacks",
    "nested_depth_attack",
    "invoke_id_attacks",
    "iec61850_attacks",
    "malformed_pdu",
    "pdu_type_boundary",
    "session_mgmt",
}

_PREVIOUSLY_UNWRAPPED_IED = {
    "ied_goose",
    "ied_setting_groups",
    "ied_disturbance_records",
}


def test_previously_unwrapped_requests_now_carry_tpkt_envelope():
    """Every Request in _define_protocol() must start with a TPKT header.

    ISO 8073 class 0 (and any conformant TPKT/COTP receiver) requires the
    first byte of every PDU on the wire to be the TPKT version (0x03).
    Several Requests built their children straight from raw MMS/ASN.1 tag
    bytes (e.g. 0xA0 PDU_CONFIRMED_REQUEST) and connected unwrapped, so a
    spec-compliant target rejected/reset the connection before the crafted
    payload ever reached the MMS/ASN.1 decoder under test.
    """
    fuzzer = MMSFuzzer(_config())
    seen = set()
    for name, rendered in _rendered_requests(fuzzer):
        if name in _PREVIOUSLY_UNWRAPPED:
            seen.add(name)
            assert rendered[0] == 0x03, (
                f"{name} does not start with a TPKT version byte: {rendered[:8].hex()}"
            )
    assert seen == _PREVIOUSLY_UNWRAPPED, f"missing requests: {_PREVIOUSLY_UNWRAPPED - seen}"


def test_ied_mode_requests_carry_tpkt_envelope():
    fuzzer = MMSFuzzer(_config(ied_mode=True))
    seen = set()
    for name, rendered in _rendered_requests(fuzzer):
        if name in _PREVIOUSLY_UNWRAPPED_IED:
            seen.add(name)
            assert rendered[0] == 0x03, (
                f"{name} does not start with a TPKT version byte: {rendered[:8].hex()}"
            )
    assert seen == _PREVIOUSLY_UNWRAPPED_IED, (
        f"missing requests: {_PREVIOUSLY_UNWRAPPED_IED - seen}"
    )
