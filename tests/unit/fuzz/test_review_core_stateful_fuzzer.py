"""Regression tests for review findings in core/stateful_fuzzer.py."""

from types import SimpleNamespace as NS
from unittest.mock import MagicMock

import pytest

from oida.fuzz.core.stateful_fuzzer import (
    AuthenticationFailedError,
    CommonState,
    RequestInfo,
    StatefulFuzzer,
)


class _F(StatefulFuzzer):
    def _define_protocol(self):  # pragma: no cover
        pass


class _Auth:
    def __init__(self, ok=True):
        self.ok = ok
        self.gens = []

    def authenticate(self, conn):
        self.gens.append(conn._connection_generation)
        return self.ok

    def get_credentials(self):
        return {"username": "u"}


def _build(auth, requires):
    f = object.__new__(_F)
    f.log = MagicMock()
    f.PROTOCOL_NAME = "x"
    f.DEFAULT_REQUEST_STATE = CommonState.AUTHENTICATED
    f.authenticator = auth
    f.state_machine = None
    f._auth_failed = False
    f._auth_callback_registered = False
    f._authenticated_conn_id = None
    f._current_state = CommonState.CONNECTED.value
    f._node_to_request_map = {}
    f._available_requests = {"REQ": RequestInfo("REQ", "", requires_state=requires)}
    conn = NS(_connection_generation=1)
    cbs = []
    session = NS(
        fuzz_node=NS(name="REQ"),
        targets=[NS(_target_connection=conn)],
        _callback_monitor=NS(on_pre_send=cbs),
    )
    f._session = session
    f._install_auth_skip = lambda: None
    f._setup_auth_callback()
    return f, conn, session, cbs[0]


def test_reauthenticates_on_every_new_connection():
    auth = _Auth()
    f, conn, session, cb = _build(auth, CommonState.AUTHENTICATED)
    for gen in (1, 2, 3):
        conn._connection_generation = gen
        cb(session.targets[0], None, session, None)
    assert auth.gens == [1, 2, 3]


def test_same_connection_authenticates_once():
    auth = _Auth()
    f, conn, session, cb = _build(auth, CommonState.AUTHENTICATED)
    cb(session.targets[0], None, session, None)
    cb(session.targets[0], None, session, None)
    assert auth.gens == [1]


def test_first_failed_auth_raises_instead_of_sending():
    f, conn, session, cb = _build(_Auth(ok=False), CommonState.AUTHENTICATED)
    with pytest.raises(AuthenticationFailedError):
        cb(session.targets[0], None, session, None)


def test_unreachable_non_auth_state_is_not_sticky():
    f, conn, session, cb = _build(_Auth(ok=True), "SOME_CUSTOM_STATE")
    with pytest.raises(AuthenticationFailedError):
        cb(session.targets[0], None, session, None)
    assert f._auth_failed is False


def test_same_connection_failed_reestablish_does_not_send():
    auth = _Auth()
    f, conn, session, cb = _build(auth, CommonState.AUTHENTICATED)
    cb(session.targets[0], None, session, None)  # establish on the connection
    # The session drops back (e.g. a mutation closed it) and re-auth now fails.
    f._current_state = CommonState.CONNECTED.value
    auth.ok = False
    with pytest.raises(AuthenticationFailedError):
        cb(session.targets[0], None, session, None)
    assert auth.gens == [1, 1]


def test_new_connection_resets_sequence_managers():
    from oida.fuzz.core.session.sequence import SequenceConfig
    from oida.fuzz.core.session.state_context import StateContext

    auth = _Auth()
    f, conn, session, cb = _build(auth, CommonState.AUTHENTICATED)
    ctx = StateContext()
    mgr = ctx.get_sequence_manager("mqtt")
    mgr.add_sequence(SequenceConfig(name="pid", initial=1))
    f._state_context = ctx
    cb(session.targets[0], None, session, None)
    for _ in range(3):
        mgr.get_and_increment("pid")
    assert mgr.get_and_increment("pid") == 4
    conn._connection_generation = 2  # reconnect
    cb(session.targets[0], None, session, None)
    assert mgr.get_and_increment("pid") == 1


def test_alternating_same_connection_failures_do_not_latch():
    """With a reused connection, every case after the first takes the
    same-connection re-establish branch. A streak that only reset on a *new*
    connection latched the campaign after 3 *non-consecutive* failures. A
    successful re-establish must clear the streak so only 3-in-a-row latch."""
    auth = _Auth()
    f, conn, session, cb = _build(auth, CommonState.AUTHENTICATED)
    f._AUTH_FAIL_LATCH = 3
    f._request_state_matches = lambda info: False  # always needs re-establish
    # 1 establish on the new connection, then alternating fail/success:
    script = iter([True, False, True, False, True, False, True])
    f._ensure_state_for_request = lambda info: next(script)

    cb(session.targets[0], None, session, None)  # new-connection establish
    for expect_fail in (True, False, True, False, True, False):
        if expect_fail:
            with pytest.raises(AuthenticationFailedError):
                cb(session.targets[0], None, session, None)
        else:
            cb(session.targets[0], None, session, None)
    assert f._auth_failed is False  # 3 non-consecutive failures never latch


def test_three_consecutive_same_connection_failures_still_latch():
    """The latch must still fire on a genuine 3-in-a-row failure streak."""
    auth = _Auth()
    f, conn, session, cb = _build(auth, CommonState.AUTHENTICATED)
    f._AUTH_FAIL_LATCH = 3
    f._request_state_matches = lambda info: False
    script = iter([True, False, False, False])
    f._ensure_state_for_request = lambda info: next(script)

    cb(session.targets[0], None, session, None)  # establish
    for _ in range(3):
        with pytest.raises(AuthenticationFailedError):
            cb(session.targets[0], None, session, None)
    assert f._auth_failed is True
