"""Regression tests for the base_fuzzer.py review findings."""

import itertools
import os
import sys
import threading
import time
import types
from unittest.mock import MagicMock

import pytest

from boofuzz import s_get, s_initialize, s_string

from oida.fuzz.core.base_fuzzer import BaseFuzzer
from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.core.connections.base import MockConnection, MockConnectionFactory


def _bare_fuzzer():
    """A BaseFuzzer instance without __init__, from a throwaway subclass.

    Clearing BaseFuzzer.__abstractmethods__ itself leaked into every later
    test on the worker (and made tests depend on running after this one).
    """
    cls = type("_BareFuzzer", (BaseFuzzer,), {})
    cls.__abstractmethods__ = frozenset()
    return object.__new__(cls)


class _Conn(MockConnection):
    info = "mock"

    def recv(self, max_bytes=1024):
        return b"x"


class _Factory(MockConnectionFactory):
    def create_connection(self, c, *a, **k):
        m = _Conn()
        m.host = c.target_ip
        m.port = c.target_port
        self.created_connections.append(m)
        return m


class _Fuzzer(BaseFuzzer):
    _n = itertools.count()

    def _define_protocol(self):
        # boofuzz keeps requests in a process-global registry; names must be unique
        name = f"req{next(self._n)}"
        self.req_name = name
        s_initialize(name)
        s_string("AAAA", name="f1")
        s_string("BBBB", name="f2")
        self._session.connect(s_get(name))


def _make(**cfg_kw):
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=9, web_interface=False, **cfg_kw)
    factory = _Factory()
    return _Fuzzer(cfg, connection_factory=factory), factory


class TestRestartCallbackSignature:
    """boofuzz calls restart callbacks with kwargs; the recovery wait must run."""

    def test_recovery_wait_runs_when_boofuzz_restarts_target(self, monkeypatch):
        fuzzer, _ = _make(restart_timeout=17)
        session = fuzzer.session
        sleeps = []
        monkeypatch.setattr(time, "sleep", lambda s: sleeps.append(s))
        session._restart_target(session.targets[0])
        assert 17 in sleeps


class TestRegeneratePayload:
    """Regenerating one case must not transmit extra cases or write result files."""

    def test_sends_exactly_one_case_and_writes_no_db(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        fuzzer, factory = _make()
        before = len(factory.created_connections)
        payload = fuzzer._regenerate_payload(3)
        assert payload
        new = factory.created_connections[before:]
        sent = [d for c in new for d in c.sent_data]
        assert sent == [payload]
        assert not os.path.exists(tmp_path / "boofuzz-results")


class TestFuzzNode:
    """--node must get the same setup and teardown as the full run."""

    def _fuzzer(self, monkeypatch, **cfg):
        fuzzer, factory = _make(**cfg)
        calls = []
        monkeypatch.setattr(fuzzer, "_preflight_check", lambda: (True, None))
        for name in ("_calibrate_timeouts", "_pre_fuzz_hook", "_apply_distribution_filtering"):
            monkeypatch.setattr(fuzzer, name, lambda *a, _n=name: calls.append(_n))
        fuzzer.session  # build the session first; it creates its own manager
        tcm = MagicMock()
        tcm.get_progress.return_value = {"actual_sends": 1}
        fuzzer._test_case_manager = tcm
        return fuzzer, calls, tcm, factory

    def test_calibration_hook_and_final_save(self, monkeypatch):
        fuzzer, calls, tcm, _ = self._fuzzer(monkeypatch)
        fuzzer.session.fuzz = MagicMock()
        fuzzer.fuzz_node("X")
        assert calls[:2] == ["_calibrate_timeouts", "_pre_fuzz_hook"]
        tcm.save_session_progress.assert_called_with(final=True)
        fuzzer.session.fuzz.assert_called_once_with("X")

    def test_distribution_filtering_applied(self, monkeypatch):
        fuzzer, calls, _, _ = self._fuzzer(monkeypatch, distribution_total=3, distribution_id=1)
        fuzzer.session.fuzz = MagicMock()
        fuzzer.fuzz_node("X")
        assert "_apply_distribution_filtering" in calls

    def test_final_save_even_when_fuzz_fails(self, monkeypatch):
        fuzzer, _, tcm, _ = self._fuzzer(monkeypatch)
        fuzzer.session.fuzz = MagicMock(side_effect=RuntimeError("boom"))
        with pytest.raises(ValueError):
            fuzzer.fuzz_node("X")
        tcm.save_session_progress.assert_called_with(final=True)

    def test_only_depth_reaches_the_wire(self, monkeypatch):
        """Depth 2 mutates both fields; depth 1 always leaves one intact."""
        fuzzer, _, _, factory = self._fuzzer(monkeypatch, only_depth=2, index_end=4)
        fuzzer.session  # builds the session and defines the protocol
        fuzzer.fuzz_node(fuzzer.req_name)
        sent = [d for c in factory.created_connections for d in c.sent_data]
        assert sent
        for payload in sent:
            assert not payload.startswith(b"AAAA")
            assert not payload.endswith(b"BBBB")


class TestPauseOnCrash:
    """--pause-on-crash must actually hold the boofuzz fuzz loop."""

    def test_session_is_paused_until_enter(self, monkeypatch):
        f = _bare_fuzzer()
        f.config = types.SimpleNamespace(pause_on_crash=True, index_start=1)
        f.monitor = None
        f._progress_stop_flag = False
        f._progress_interval = 0.05
        f._crash_paused = False
        f._session = types.SimpleNamespace(
            is_paused=False,
            num_cases_actually_fuzzed=0,
            total_mutant_index=0,
            current_test_case_name="",
        )

        class TCM:
            def get_progress(self):
                return {"current_case": 1, "actual_sends": 1, "crash_count": 1}

        f._test_case_manager = TCM()
        r, w = os.pipe()
        reader = os.fdopen(r)
        monkeypatch.setattr(sys, "stdin", reader)
        t = f._start_progress_monitor()
        try:
            deadline = time.time() + 5
            while not f._session.is_paused and time.time() < deadline:
                time.sleep(0.02)
            assert f._session.is_paused is True
            os.write(w, b"\n")
            deadline = time.time() + 5
            while f._session.is_paused and time.time() < deadline:
                time.sleep(0.02)
            assert f._session.is_paused is False
        finally:
            f._progress_stop_flag = True
            os.close(w)
            t.join(3)
            reader.close()
            assert isinstance(t, threading.Thread)
