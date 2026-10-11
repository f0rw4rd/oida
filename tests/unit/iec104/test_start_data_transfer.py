"""IEC 104 connect must start data transfer (STARTDT) before any command.

c104 with Init.NONE opens the link muted. connect() returned as soon as
is_connected was true, so a General Interrogation could go out with no
STARTDT before it; a spec-correct station acknowledges it (S-frame) and
ignores it, and the scan reports 0 points (seen in an integration capture
against the fixed iec104 mock). Two traps on the way to the fix, both seen
in captures:
- is_connected / is_muted already read "connected, not muted" while the
  state is still CLOSED_AWAIT_OPEN; an unmute issued then is a no-op;
- unmute() can return True without STARTDT reaching the wire when it races
  the link opening, so it has to be re-sent while the link stays muted.
"""

from enum import Enum
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from oida.protocols.iec104.scanner import IEC104Scanner


class _State(Enum):
    CLOSED_AWAIT_OPEN = 1
    OPEN_MUTED = 2
    OPEN = 3


class _FakeConnection:
    """Replays a state sequence; the Nth unmute while OPEN_MUTED opens it."""

    def __init__(self, states, unmutes_needed=1):
        self._states = list(states)
        self._unmutes_needed = unmutes_needed
        self.unmute_calls_by_state = []

    @property
    def state(self):
        if len(self._states) > 1:
            return self._states.pop(0)
        return self._states[0]

    def unmute(self):
        current = self._states[0]
        self.unmute_calls_by_state.append(current)
        if current is _State.OPEN_MUTED:
            self._unmutes_needed -= 1
            if self._unmutes_needed <= 0:
                self._states = [_State.OPEN]
        return True


def _scanner():
    scanner = IEC104Scanner({"rhost": "127.0.0.1", "rport": 2404, "timeout": 3})
    scanner.logger = MagicMock()
    return scanner


def _run(conn):
    c104 = SimpleNamespace(ConnectionState=_State)
    with (
        patch("oida.protocols.iec104.scanner._deps._get_c104", return_value=c104),
        patch("oida.protocols.iec104.scanner.time.sleep"),
    ):
        return _scanner()._start_data_transfer(conn)


def test_unmute_waits_for_open_muted_not_await_open():
    conn = _FakeConnection([_State.CLOSED_AWAIT_OPEN] * 3 + [_State.OPEN_MUTED])
    assert _run(conn) is True
    assert _State.CLOSED_AWAIT_OPEN not in conn.unmute_calls_by_state
    assert conn.unmute_calls_by_state == [_State.OPEN_MUTED]


def test_unmute_is_resent_when_startdt_was_lost():
    conn = _FakeConnection([_State.OPEN_MUTED], unmutes_needed=2)
    assert _run(conn) is True
    assert conn.unmute_calls_by_state == [_State.OPEN_MUTED, _State.OPEN_MUTED]


def test_already_open_needs_no_unmute():
    conn = _FakeConnection([_State.OPEN])
    assert _run(conn) is True
    assert conn.unmute_calls_by_state == []


def test_never_unmuted_reports_false_and_warns():
    conn = _FakeConnection([_State.OPEN_MUTED], unmutes_needed=10**6)
    scanner = _scanner()
    c104 = SimpleNamespace(ConnectionState=_State)
    with (
        patch("oida.protocols.iec104.scanner._deps._get_c104", return_value=c104),
        patch("oida.protocols.iec104.scanner.time.sleep"),
    ):
        assert scanner._start_data_transfer(conn) is False
    scanner.logger.warning.assert_called_once()
