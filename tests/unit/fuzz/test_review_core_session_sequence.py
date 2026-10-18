"""Direction-aware advancing in SequenceManager."""

from oida.fuzz.core.session.sequence import SequenceConfig, SequenceDirection, SequenceManager


def _mgr():
    m = SequenceManager("t")
    m.add_sequence(SequenceConfig("s", direction=SequenceDirection.SEND))
    m.add_sequence(SequenceConfig("r", direction=SequenceDirection.RECEIVE))
    m.add_sequence(SequenceConfig("b", direction=SequenceDirection.BOTH))
    return m


def test_receive_sequence_advances_only_on_receive():
    m = _mgr()
    m.on_send("r")
    m.on_send("r")
    assert m.get("r") == 0
    assert m.on_receive("r") == 0
    assert m.on_receive("r") == 1
    assert m.get("r") == 2


def test_send_sequence_ignores_receive_events():
    m = _mgr()
    m.on_receive("s")
    assert m.get("s") == 0
    assert m.on_send("s") == 0
    assert m.get("s") == 1


def test_both_advances_in_both_directions():
    m = _mgr()
    m.on_send("b")
    m.on_receive("b")
    assert m.get("b") == 2
