"""Regression tests for oida.fuzz.protocols.tcp_state_integration."""

from unittest.mock import MagicMock

from boofuzz.monitors.callback_monitor import CallbackMonitor

from oida.fuzz.protocols.tcp_state_integration import TCPStateTracker


def _registered_tracker():
    fz = MagicMock()
    fz.use_raw_socket = True
    tracker = TCPStateTracker(fz)
    cm = CallbackMonitor()
    sess = MagicMock()
    sess._callback_monitor = cm
    sess.register_post_test_case_callback = lambda f: cm.on_post_send.append(f)
    fz.session = sess
    tracker.register_callbacks()
    return tracker, cm, sess


def test_callbacks_accept_boofuzz_keyword_invocation():
    """boofuzz calls callbacks with keyword args; they must reach the tracker."""
    tracker, cm, sess = _registered_tracker()
    tracker._on_pre_send = MagicMock()
    tracker._on_post_send = MagicMock()
    lg = MagicMock()
    cm.pre_send(target=MagicMock(), fuzz_data_logger=lg, session=sess)
    cm.post_send(target=MagicMock(), fuzz_data_logger=lg, session=sess)
    assert not lg.log_error.called, lg.log_error.call_args_list
    tracker._on_pre_send.assert_called_once_with(sess)
    tracker._on_post_send.assert_called_once_with(sess)
    assert len(cm.on_pre_send) == 1 and len(cm.on_post_send) == 1


def test_keyword_invoked_pre_send_drives_real_state_transition():
    """The keyword-invoked callback reaches the real _on_pre_send and moves state."""
    tracker, cm, sess = _registered_tracker()
    tracker.fuzzer.state_machine.get_current_state_name.return_value = "CLOSED"
    transitions = []
    tracker._transition_to = lambda state, trigger, force=False: transitions.append(
        (state, trigger)
    )
    sess.fuzz_node.name = "TCP_SYN"
    sess.targets = []
    cm.pre_send(target=MagicMock(), fuzz_data_logger=MagicMock(), session=sess)
    assert transitions == [("SYN_SENT", "sent_TCP_SYN")]


def _syn_packet() -> bytes:
    import struct

    # sport, dport, seq, ack, offset<<4, flags(SYN), win, csum, urg
    return struct.pack("!HHIIBBHHH", 1234, 80, 0, 0, 5 << 4, 0x02, 8192, 0, 0)


def test_unknown_request_infers_state_from_current_packet_not_previous():
    """pre_send sees stale last_send; the SYN being sent must move state this case."""
    tracker, cm, sess = _registered_tracker()
    tracker.fuzzer.state_machine.get_current_state_name.return_value = "CLOSED"
    tracker._transition_to = MagicMock(return_value=True)
    lg = MagicMock()
    sess.fuzz_node.name = "Some_Unmapped_Request"
    sess.targets = []
    sess.last_send = None  # case 1: boofuzz has not sent anything yet

    cm.pre_send(target=MagicMock(), fuzz_data_logger=lg, session=sess)
    # boofuzz transmits, then sets last_send
    sess.last_send = _syn_packet()
    cm.post_send(target=MagicMock(), fuzz_data_logger=lg, session=sess)

    states = [c.args[0] for c in tracker._transition_to.call_args_list]
    assert "SYN_SENT" in states, tracker._transition_to.call_args_list
