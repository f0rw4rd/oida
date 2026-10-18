"""Round-2 regressions for oida.fuzz.core.connections.tcp."""

from oida.fuzz.core.connections.tcp import IEC104SocketConnection


def _conn():
    c = IEC104SocketConnection("127.0.0.1", 1)
    c._send_seq = 5
    return c


def test_us_frames_with_fuzzed_control_1_are_not_stamped():
    c = _conn()
    for ctrl in (0x00, 0x02, 0x10, 0xFE):
        frame = bytes([0x68, 4, ctrl, 0, 0, 0])
        assert c._stamp_sequence(frame) == frame
    assert c._send_seq == 5


def test_i_frame_still_stamped():
    c = _conn()
    c._recv_seq = 3
    frame = bytes([0x68, 10, 0, 0, 0, 0]) + bytes(6)
    out = c._stamp_sequence(frame)
    assert out[2:6] == bytes([10, 0, 6, 0])
    assert c._send_seq == 6
