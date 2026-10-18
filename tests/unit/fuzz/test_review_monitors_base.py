"""Regression tests for monitors/base.py review findings."""

import time

from oida.fuzz.monitors import CombinedMonitor
from oida.fuzz.monitors.base import ProtocolMonitor


class _Scripted(ProtocolMonitor):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.seq = []

    def _check_alive_once(self, fuzz_data_logger=None):
        return self.seq.pop(0) if self.seq else True


def test_rate_limited_check_after_success_is_not_a_crash():
    m = _Scripted("127.0.0.1", 1, check_interval=1, retry_count=2, failure_threshold=3)
    c = CombinedMonitor("127.0.0.1", 1, check_interval=1)
    c.set_monitors([m])

    m.seq = [False, False]
    assert c.post_send() is False  # failed round below threshold
    time.sleep(0.25)
    m.seq = [True]
    assert c.post_send() is True  # target answered
    # Next case lands inside the 0.2s rate limit; target is healthy.
    assert c.post_send() is True
    assert c.post_send() is True
