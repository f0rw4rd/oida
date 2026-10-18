"""Regression tests for review findings in fuzz/analysis/predictability.py."""

import random

import pytest

from oida.fuzz.analysis.predictability import PredictabilityPattern, classify_sequence


def _lcg(a, c, seed, n=32, bits=32):
    x, out = seed, []
    for _ in range(n):
        x = (a * x + c) % (1 << bits)
        out.append(x)
    return out


@pytest.mark.parametrize("c", [0, 2, 1013904223])
def test_lcg_detected_for_even_and_zero_increment(c):
    seq = _lcg(1664525, c, 12345)
    v = classify_sequence(seq, 32)
    assert v.pattern is PredictabilityPattern.LCG
    assert v.predictable is True
    a, cc = v.params["a"], v.params["c"]
    assert all((a * seq[i] + cc) % 2**32 == seq[i + 1] for i in range(len(seq) - 1))


def test_coarse_clock_with_repeats_is_predictable():
    rng = random.Random(1)
    for start in (0xF0, 0x7FF0, 0xFFF0):
        t, seq = start, []
        for _ in range(32):
            t += rng.choice([0, 1, 2, 3])
            seq.append(t)
        v = classify_sequence(seq, 16)
        assert v.predictable is True, (start, v.pattern)
