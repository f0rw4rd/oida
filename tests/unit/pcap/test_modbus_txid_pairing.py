"""Modbus read responses inherit address/quantity from their own request.

The listener used one FIFO of request addresses per client/server pair and
only popped it for responses without address info. Write responses echo
their address, so they never popped, and every later read response took the
address of an older request: 161 of 180 read responses in
filtered_modbus.pcap carried the wrong address/quantity. Pairing is now by
MBAP transaction id, and every response consumes its request.
"""

import asyncio

from oida.pcap.modbus import ModbusPassiveListener

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

FILTERED_MODBUS = FIXTURES_ROOT / "modbus" / "filtered_modbus.pcap"


def _run_ek(path):
    import pyshark

    listener = ModbusPassiveListener("lo")
    asyncio.set_event_loop(asyncio.new_event_loop())
    cap = pyshark.FileCapture(str(path), use_ek=True, keep_packets=False)
    try:
        for packet in cap:
            listener.feed_packet(packet)
    finally:
        cap.close()
    return listener


def _read_response_mismatches(listener):
    requests = {}
    total = wrong = 0
    for ix in listener.interactions:
        d = ix.details
        client = ix.src_ip if ix.direction == "request" else ix.dst_ip
        key = (client, d.get("trans_id"), d.get("function_code"))
        if ix.direction == "request":
            requests[key] = (d.get("address"), d.get("quantity"))
        elif key in requests and d.get("function_code") in (1, 2, 3, 4):
            total += 1
            if (d.get("address"), d.get("quantity")) != requests[key]:
                wrong += 1
    return total, wrong


@requires_pyshark
def test_read_responses_take_address_of_their_own_request():
    _skip_unless_exists(FILTERED_MODBUS)
    listener = _run_ek(FILTERED_MODBUS)
    total, wrong = _read_response_mismatches(listener)
    # tshark: 180 FC1-4 responses on port 502 that answer a captured request.
    assert total == 180
    assert wrong == 0


def test_write_response_consumes_its_request():
    listener = ModbusPassiveListener("lo")
    pair = ("10.0.0.1", "10.0.0.2", 40000, 1)

    def corr(is_req, addr, fc, tid):
        return listener._correlate_request(
            is_req, addr, pair[0], pair[1], pair[2], pair[3], fc, tid
        )

    corr(True, (100, 1), 6, 1)  # write single register
    corr(True, (0, 10), 3, 2)  # read holding registers
    # The write response echoes its address, the read response does not.
    assert corr(False, (100, 1), 6, 1) == (100, 1)
    assert corr(False, None, 3, 2) == (0, 10)
    # Out-of-order responses still pair by transaction id.
    corr(True, (5, 2), 3, 3)
    corr(True, (7, 4), 3, 4)
    assert corr(False, None, 3, 4) == (7, 4)
    assert corr(False, None, 3, 3) == (5, 2)
