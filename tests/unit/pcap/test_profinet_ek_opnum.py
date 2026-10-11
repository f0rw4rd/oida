"""PROFINET PNIO-CM over DCE/RPC: the listener reads the opnum in EK mode.

tshark puts the PNIO-CM fields of a DCE/RPC packet under the
``pn_io_device`` layer but keeps their ``pn_io.*`` names, so the EK keys are
``pn_io_pn_io_opnum``. PyShark's EkLayer resolves only keys prefixed with its
own layer name, so the opnum looked absent and every packet became ``Op-1``:
the cisagov write capture (150 Write requests, 151 responses per tshark)
reported 0 writes. Each service also counts once, on the request.
"""

import pyshark

from oida.pcap.profinet import PROFINETPassiveListener

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

WRITE_PCAP = FIXTURES_ROOT / "profinet" / "cisagov_profinet_io_cm_write.pcapng"
CONTROL_PCAP = FIXTURES_ROOT / "profinet" / "cisagov_profinet_io_cm_control.pcapng"


def _run(path):
    _skip_unless_exists(path)
    listener = PROFINETPassiveListener(interface="lo")
    cap = pyshark.FileCapture(
        str(path), use_ek=True, keep_packets=False, display_filter=listener.DISPLAY_FILTER
    )
    try:
        listener.feed_packets(cap)
    finally:
        cap.close()
    return listener


def _ops(listener):
    ops = {}
    for ix in listener.interactions:
        key = (ix.direction, ix.operation)
        ops[key] = ops.get(key, 0) + 1
    return ops


@requires_pyshark
def test_write_capture_counts_every_write_request_once():
    # tshark -Y pn_io.opnum -T fields -e dcerpc.pkt_type -e pn_io.opnum:
    # 150 x (0 request, 3 Write), 151 x (2 response, 3 Write)
    listener = _run(WRITE_PCAP)
    assert _ops(listener) == {("request", "Write"): 150, ("response", "Write"): 151}
    assert sum(s.write_count for s in listener.sessions.values()) == 150
    assert sum(s.read_count for s in listener.sessions.values()) == 0


@requires_pyshark
def test_control_capture_counts_control_requests():
    # tshark: 145 Control requests (opnum 4), 144 responses.
    listener = _run(CONTROL_PCAP)
    assert _ops(listener) == {("request", "Control"): 145, ("response", "Control"): 144}
    assert sum(s.control_count for s in listener.sessions.values()) == 145
