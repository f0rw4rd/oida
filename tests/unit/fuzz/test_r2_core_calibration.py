"""Round-2 regression tests for fuzz/core/calibration.py."""

import random

from oida.fuzz.core.calibration import DriftDetector, RobustStats


def _trips(d, base, n=1000, jitter=5e-5):
    rng = random.Random(1)
    return sum(d.add(base + rng.uniform(0, jitter)) for _ in range(n))


def test_zero_std_baseline_does_not_alarm_on_ordinary_jitter():
    # std=0 used to clamp to 1e-6 -> h=5us, so tens of us of jitter tripped constantly
    assert _trips(DriftDetector(0.001, 0.0), 0.001) < 5


def test_zero_mad_from_identical_samples_does_not_storm():
    s = RobustStats.from_samples([0.0005] * 30)
    assert s.mad_scaled == 0.0
    assert _trips(DriftDetector(s.median, s.mad_scaled), 0.0005, jitter=4e-5) < 5


def test_recenter_with_zero_mad_keeps_floor():
    d = DriftDetector(0.001, 0.0)
    d.recenter(0.001, 0.0)
    assert _trips(d, 0.001) < 5


def test_real_step_still_detected_with_zero_std():
    d = DriftDetector(0.001, 0.0)
    assert any(d.add(0.011) for _ in range(20))
