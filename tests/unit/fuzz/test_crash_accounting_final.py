"""Regression tests for the final crash-accounting / reporting batch.

1. A successful probe clears the per-case failure marker, so a healthy target is
   not reported failed on every rate-limited check (CombinedMonitor drives
   ``_check_alive`` directly; ``pre_send`` never clears the marker there).
2. A resumed run with no new crashes must not erase earlier crashes
   (``total_crashes`` is max(metadata, rows)).
3. Stale checkpoint metadata must not shadow real crash rows.
4. A monitor-confirmed abort is not reported as a completed campaign.
5. A single sub-threshold failed probe is not a crash.
"""

from types import SimpleNamespace

import pytest
from boofuzz.exception import BoofuzzFailure

from oida import fuzz_cli
from oida.fuzz.core.base_fuzzer import BaseFuzzer
from oida.fuzz.core.database.orm import SQLAlchemyDatabase
from oida.fuzz.core.session.manager import TestCaseManager
from oida.fuzz.monitors import CombinedMonitor
from oida.fuzz.monitors.base import ProtocolMonitor


class _ScriptedMonitor(ProtocolMonitor):
    def __init__(self, results, **kwargs):
        kwargs.setdefault("max_recovery_attempts", 0)
        super().__init__("127.0.0.1", 9999, **kwargs)
        self._results = list(results)
        self._idx = 0
        self.corroboration_delay = 0.0

    def _check_alive_once(self, fuzz_data_logger=None) -> bool:
        val = self._results[min(self._idx, len(self._results) - 1)]
        self._idx += 1
        return val


def _unrate_limit(mon):
    mon.last_check_time = 0


# --- 1. sticky _failed_this_case -------------------------------------------


def test_probe_success_clears_failed_this_case_without_pre_send():
    mon = _ScriptedMonitor([False, True], retry_count=1, failure_threshold=3)
    assert mon._check_alive() is False  # sub-threshold failed round
    _unrate_limit(mon)
    assert mon._check_alive() is True  # real probe succeeds
    # Immediately rate-limited: healthy target must stay healthy.
    assert mon._check_alive() is True
    assert mon._failed_this_case is False


# --- 5. sub-threshold blip is not a crash ----------------------------------


def test_single_subthreshold_blip_is_not_a_crash():
    child = _ScriptedMonitor([False, True], retry_count=1, failure_threshold=3)
    combined = CombinedMonitor("127.0.0.1", 9999, monitors=[child], check_interval=1)
    combined.post_send()  # one failed round
    assert combined.total_failures >= 1  # raw counter did move
    assert BaseFuzzer._monitor_observed_crash(combined) is False
    mgr = SimpleNamespace(_crash_count=0)
    BaseFuzzer._reconcile_crash_count(mgr, combined)
    assert mgr._crash_count == 0


def test_threshold_crossing_is_a_crash():
    child = _ScriptedMonitor([False], retry_count=1, failure_threshold=2)
    combined = CombinedMonitor("127.0.0.1", 9999, monitors=[child], check_interval=1)
    for _ in range(3):
        _unrate_limit(child)
        try:
            combined.post_send()
        except BoofuzzFailure:
            break
    assert BaseFuzzer._monitor_observed_crash(combined) is True


# --- 2 / 3. total_crashes never regresses ----------------------------------


def _fuzzer():
    cfg = SimpleNamespace(
        session_filename="unused",
        monitor_check_interval=2,
        protocol="modbus",
        seed=None,
        options={},
        target_ip="127.0.0.1",
        target_port=502,
    )
    log = SimpleNamespace(
        display=lambda *a, **k: None,
        success=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        fail=lambda *a, **k: None,
        debug=lambda *a, **k: None,
    )
    return SimpleNamespace(config=cfg, log=log, session=None)


def _manager(path):
    db = SQLAlchemyDatabase(str(path))
    return TestCaseManager(_fuzzer(), database=db, store_all_payloads=False), db


def test_resume_without_new_crashes_keeps_earlier_total(tmp_path):
    path = tmp_path / "s.db"
    m1, _ = _manager(path)
    m1.record_test_case(test_id=1, name="a", payload=b"\x01", result="pass")
    m1.record_test_case(test_id=2, name="b", payload=b"\x02", result="crash", crash_info="boom")
    m1.save_session_progress(final=True)

    m2, db2 = _manager(path)  # resumed run: fresh manager, 0 new crashes
    m2.record_test_case(test_id=3, name="c", payload=b"\x03", result="pass")
    m2.save_session_progress(final=True)

    assert SQLAlchemyDatabase(str(path)).get_stats()["total_crashes"] == 1


def test_stale_zero_metadata_does_not_shadow_crash_rows(tmp_path):
    path = tmp_path / "s.db"
    m, db = _manager(path)
    m.record_test_case(test_id=1, name="a", payload=b"\x01", result="pass")
    m.save_session_progress()  # periodic checkpoint: crash_count=0
    m.record_test_case(test_id=2, name="b", payload=b"\x02", result="crash", crash_info="boom")
    # no final save (fuzz_node path / kill -9)
    assert db.get_stats()["total_crashes"] >= 1


def test_fuzz_node_flushes_final_checkpoint():
    saved = []
    stub = SimpleNamespace(
        _preflight_check=lambda: (True, None),
        _get_fuzz_logger=lambda: SimpleNamespace(success=lambda *a, **k: None),
        _apply_mutation_seed=lambda: None,
        _calibrate_timeouts=lambda log: None,
        _pre_fuzz_hook=lambda: None,
        _post_fuzz_hook=lambda: None,
        config=SimpleNamespace(distribution_total=None, distribution_id=None, log_session=False),
        monitor=None,
        session=SimpleNamespace(fuzz=lambda node: None),
        _test_case_manager=SimpleNamespace(
            save_session_progress=lambda final=False: saved.append(final),
            get_progress=lambda: {"actual_sends": 1},
        ),
    )
    # fuzz_node delegates the final flush to the shared _run_fuzz_loop.
    stub._run_fuzz_loop = lambda log, run: BaseFuzzer._run_fuzz_loop(stub, log, run)
    BaseFuzzer.fuzz_node(stub, "node")
    assert saved == [True]


# --- 4. monitor-confirmed abort --------------------------------------------


@pytest.fixture
def run_abortable(monkeypatch):
    from oida.fuzz.core import application
    from oida.fuzz.core.session import manager

    def _run(raises):
        monkeypatch.setattr(
            manager, "create_fuzzer", lambda proto, cfg: SimpleNamespace(config=cfg)
        )

        def fake_execute(self, args, fuzzer):
            if raises:
                raise BoofuzzFailure("Recovery failed after all attempts")
            return 0

        monkeypatch.setattr(application.FuzzerApplication, "_execute_command", fake_execute)
        from tests.unit.fuzz.test_fuzz_cli_dispatch import _parse_fuzz

        args = _parse_fuzz("modbus", "127.0.0.1", "--nolog")
        return fuzz_cli.run_fuzzing(args, "modbus", "127.0.0.1")

    return _run


def test_abort_is_not_reported_as_success(run_abortable, capsys):
    from oida.fuzz.core.application import EXIT_TARGET_UNRESPONSIVE

    rc = run_abortable(True)
    out = capsys.readouterr().out
    assert rc == EXIT_TARGET_UNRESPONSIVE != 0
    assert "Fuzzing completed" not in out
    assert "aborted" in out and "incomplete" in out


def test_complete_run_still_exits_zero(run_abortable, capsys):
    assert run_abortable(False) == 0
    assert "Fuzzing completed" in capsys.readouterr().out
