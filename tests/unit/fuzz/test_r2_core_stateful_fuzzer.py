"""Round-2 regression tests for StatefulFuzzer auth-failure handling."""

from types import SimpleNamespace as NS
from unittest.mock import MagicMock

from oida.fuzz.core.base_fuzzer import CommonState, RequestInfo
from oida.fuzz.core.stateful_fuzzer import AuthenticationFailedError

from tests.unit.fuzz.test_stateful_fuzzer_fixes import _make_fuzzer


class _Auth:
    def __init__(self, results):
        self.results = list(results)
        self.calls = 0

    def authenticate(self, conn):
        self.calls += 1
        r = self.results.pop(0) if self.results else True
        if isinstance(r, Exception):
            raise r
        return r

    def get_credentials(self):
        return {"username": "u"}


def _drive(default_state, req_state, auth, n):
    f = _make_fuzzer(default_state=default_state, authenticator=auth)
    f._available_requests = {"R": RequestInfo("R", "", requires_state=req_state)}
    target = MagicMock()
    session = MagicMock()
    session._callback_monitor.on_pre_send = []
    session.targets = [target]
    f._session = session
    f._setup_auth_callback()
    cb = session._callback_monitor.on_pre_send[-1]
    out = []
    for _ in range(n):
        target._target_connection = NS(_connection_generation=1)
        session.fuzz_node = NS(name="R")
        try:
            cb(target, MagicMock(), session, MagicMock())
            out.append("sent")
        except AuthenticationFailedError as e:
            out.append(str(e))
    return f, out


def _hint(f):
    return any("Use --option" in str(c) for c in f.log.fail.call_args_list)


def test_default_state_failed_login_reports_credentials_hint():
    # MQTT-like: DEFAULT_REQUEST_STATE is not AUTHENTICATED, request has no state.
    f, out = _drive("READY", None, _Auth([False]), 1)
    assert _hint(f)
    assert out == ["Authentication failed"]


def test_single_transient_login_failure_does_not_latch():
    f, out = _drive(
        CommonState.AUTHENTICATED,
        CommonState.AUTHENTICATED,
        _Auth([TimeoutError("recv")]),
        3,
    )
    assert out == ["Authentication failed", "sent", "sent"]
    assert f._auth_failed is False


def test_consecutive_login_failures_latch():
    f, out = _drive(CommonState.AUTHENTICATED, CommonState.AUTHENTICATED, _Auth([False] * 10), 5)
    assert f._auth_failed is True
    assert out[-1] == "Authentication previously failed"
