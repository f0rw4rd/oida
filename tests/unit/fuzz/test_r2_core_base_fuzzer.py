"""Round-2 regression tests for oida.fuzz.core.base_fuzzer."""

import io
import socket
import sys
import threading
import time
from types import SimpleNamespace

from oida.fuzz.core.base_fuzzer import BaseFuzzer
from oida.fuzz.core.config import FuzzerConfig


def _bare_fuzzer():
    """A BaseFuzzer instance without __init__, from a throwaway subclass.

    Clearing BaseFuzzer.__abstractmethods__ itself leaked into every later
    test on the worker (and made tests depend on running after this one).
    """
    cls = type("_BareFuzzer", (BaseFuzzer,), {})
    cls.__abstractmethods__ = frozenset()
    return object.__new__(cls)


class _CountingSession(SimpleNamespace):
    """Counts is_paused False->True transitions."""

    def __setattr__(self, k, v):
        if k == "is_paused" and v and not self.__dict__.get("is_paused"):
            self.__dict__["pauses"] = self.__dict__.get("pauses", 0) + 1
        super().__setattr__(k, v)


def _bare(pause=True, monitor=None, crash_count=1):
    f = _bare_fuzzer()
    f.config = SimpleNamespace(pause_on_crash=pause, index_start=1)
    f.monitor = monitor
    f._progress_stop_flag = False
    f._progress_interval = 0.02
    f._session = _CountingSession(
        is_paused=False,
        num_cases_actually_fuzzed=0,
        total_mutant_index=0,
        current_test_case_name="",
    )

    class TCM:
        def get_progress(self):
            return {"current_case": 1, "actual_sends": 1, "crash_count": crash_count}

    f._test_case_manager = TCM()
    return f


def _run_ticks(f, seconds=0.4):
    t = f._start_progress_monitor()
    time.sleep(seconds)
    f._progress_stop_flag = True
    t.join(3)


class TestPauseOnCrash:
    def test_cumulative_crash_count_pauses_once(self, monkeypatch):
        f = _bare(monitor=SimpleNamespace(monitors=[SimpleNamespace(crashed=False)]))
        monkeypatch.setattr(sys, "stdin", io.StringIO("\n" * 100))
        _run_ticks(f)
        assert f._session.pauses == 1

    def test_eof_does_not_repause(self, monkeypatch):
        f = _bare()
        monkeypatch.setattr(sys, "stdin", io.StringIO(""))
        _run_ticks(f)
        assert f._session.pauses == 1

    def test_pauses_during_outage_once(self, monkeypatch):
        child = SimpleNamespace(crashed=True, crash_info={"test_case": 7})
        f = _bare(monitor=SimpleNamespace(monitors=[child]), crash_count=0)
        monkeypatch.setattr(sys, "stdin", io.StringIO("\n" * 100))
        _run_ticks(f)
        assert f._session.pauses == 1

    def test_progress_flag_reset_between_runs(self):
        f = _bare(pause=False, crash_count=0)
        _run_ticks(f, 0.1)
        assert f._progress_stop_flag is True
        t = f._start_progress_monitor()
        try:
            time.sleep(0.2)
            assert t.is_alive()
        finally:
            f._progress_stop_flag = True
            t.join(3)


def _monitor(**kw):
    kw.setdefault("crashed", False)
    kw.setdefault("total_failures", 0)
    kw.setdefault("consecutive_failures", 0)
    kw.setdefault("monitors", [])
    return SimpleNamespace(**kw)


def test_subthreshold_blip_is_not_a_crash():
    child = SimpleNamespace(crashed=False, total_failures=1)
    mon = _monitor(total_failures=1, monitors=[child])
    assert BaseFuzzer._monitor_observed_crash(mon) is False
    mgr = SimpleNamespace(_crash_count=0)
    BaseFuzzer._reconcile_crash_count(mgr, mon)
    assert mgr._crash_count == 0


def test_restart_command_armed_on_custom_monitors():
    from oida.fuzz.protocols.dns import DNSFuzzer

    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=5353,
        restart_command=["true"],
        web_interface=False,
        log_session=False,
    )
    f = DNSFuzzer(cfg)
    assert f.monitor.monitors
    assert all(getattr(m, "restart_command", None) == ["true"] for m in f.monitor.monitors)


def test_regenerate_payload_returns_when_tcp_target_down():
    from boofuzz import s_get, s_initialize, s_string

    class F(BaseFuzzer):
        def _define_protocol(self):
            s_initialize("rq1")
            s_string("AAAA", name="f1")
            self._session.connect(s_get("rq1"))

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=port,
        web_interface=False,
        reuse_target_connection=False,
        restart_timeout=1,
    )
    f = F(cfg)
    res = {}

    def run():
        try:
            res["r"] = f._regenerate_payload(1)
        except BaseException as e:  # noqa: BLE001
            res["e"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(30)
    assert not t.is_alive(), "regenerate hung on a down target"
    assert isinstance(res.get("e"), ValueError)


def test_distribution_filter_does_not_stack():
    f = _bare_fuzzer()
    f.config = SimpleNamespace(distribution_total=1, distribution_id=1)
    f.log = SimpleNamespace(display=lambda *a, **k: None)
    calls = []
    f._session = SimpleNamespace(
        total_mutant_index=0, _fuzz_current_case=lambda ctx: calls.append(ctx)
    )
    f._apply_distribution_filtering()
    f._apply_distribution_filtering()
    f._session._fuzz_current_case("x")
    assert f.distribution_stats["total_cases"] == 1
    assert calls == ["x"]


def test_calibration_runs_once_per_fuzzer():
    f = _bare_fuzzer()
    f.config = SimpleNamespace(calibrate=True)
    n = []
    f._monitors_to_calibrate = lambda: n.append(1) or []
    f._select_probe_monitor = lambda m: None
    f.log = SimpleNamespace(debug=lambda *a, **k: None)
    f._calibrate_timeouts(f.log)
    f._calibrate_timeouts(f.log)
    assert len(n) == 1
