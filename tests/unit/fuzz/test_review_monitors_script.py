"""Regression tests for ScriptMonitor review findings."""

from oida.fuzz.monitors.script import ScriptMonitor


class _Result:
    returncode = 0


class _Runner:
    def __init__(self):
        self.timeouts = []

    def run(self, cmd, **kw):
        self.timeouts.append(kw.get("timeout"))
        return _Result()


def test_calibration_overwrite_does_not_shrink_script_budget():
    runner = _Runner()
    mon = ScriptMonitor(host="x", command=["true"], timeout=5.0, command_runner=runner)
    mon.timeout = 0.5  # what BaseFuzzer._calibrate_timeouts does
    assert mon._check_alive_once() is True
    assert runner.timeouts == [5.0]


def test_rto_adaptation_does_not_shrink_script_budget():
    runner = _Runner()
    mon = ScriptMonitor(host="x", command="true", timeout=8.0, command_runner=runner)
    mon.timeout = 0.5
    mon._check_alive_once()
    assert runner.timeouts[-1] == 8.0
