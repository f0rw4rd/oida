"""Round-2 regression tests for AgentMonitor."""

from oida.fuzz.monitors.agent import AgentMonitor


def test_crash_seen_during_recovery_does_not_latch():
    m = AgentMonitor("127.0.0.1")
    m.recovery_backoff_base = 0
    calls = []

    def fake(*cmds):
        calls.append(cmds)
        if cmds == ("STATUS",):
            n = sum(1 for c in calls if c == ("STATUS",))
            return [{"state": "crash" if n == 1 else "up"}]
        return [{"kind": "segv"}]

    m._session = fake
    m._maybe_restart_target = lambda *a, **k: None
    m._on_crash_detected()
    assert m.crashed
    assert m._try_recovery() is False
    assert m._agent_crash_latched is False
    assert m._try_recovery() is True


def test_crash_before_recorded_still_latches():
    m = AgentMonitor("127.0.0.1")
    m._session = lambda *c: [{"state": "crash"}] if c == ("STATUS",) else [{"kind": "x"}]
    assert m._check_alive_once() is False
    assert m._agent_crash_latched is True
