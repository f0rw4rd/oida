"""Telnet character mode: DEL/BS/EC erase the previous typed character (RFC 854)."""

import pytest

from oida.pcap.telnet import TelnetPassiveListener, TelnetState

pytestmark = [pytest.mark.unit]

C, S = "10.0.0.9", "10.0.0.1"


def _typed(keys, state=TelnetState.WAIT_FOR_USERNAME):
    lst = TelnetPassiveListener(interface="lo", timeout=1)
    sess = lst._get_session(C, S)
    sess.state = state
    for k in keys:
        lst._process_client_packet(C, S, k)
    return lst, sess


def test_del_erases_previous_username_character():
    _, sess = _typed("rooX\x7ft\r")
    assert sess.username_buffer == "root"


def test_backspace_erases_previous_password_character():
    _, sess = _typed("toXr\x08\x08or", TelnetState.WAIT_FOR_PASSWORD)
    assert sess.password_buffer == "toor"


def test_erase_in_a_single_segment_and_on_empty_buffer():
    _, sess = _typed(["\x7fab\x08\x7fc"])
    assert sess.username_buffer == "c"


def test_ec_command_erases_one_character():
    lst, sess = _typed("adminX")
    lst._erase_characters(C, S, 1)
    assert sess.username_buffer == "admin"
    lst._erase_characters(C, S, 99)
    assert sess.username_buffer == ""


def test_line_mode_unchanged():
    _, sess = _typed(["root"])
    assert sess.username_buffer == "root"
