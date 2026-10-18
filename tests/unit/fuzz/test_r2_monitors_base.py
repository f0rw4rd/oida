"""Round-2 regressions for monitors/base.py."""

import time

from oida.fuzz.monitors.base import ProtocolMonitor


class _M(ProtocolMonitor):
    def __init__(self, **kw):
        super().__init__(host="127.0.0.1", port=1, **kw)
        self.alive = True
        self.calls = 0

    def _check_alive_once(self, fuzz_data_logger=None):
        self.calls += 1
        return self.alive


def test_post_send_probes_after_same_case_pre_send_probe():
    m = _M(check_interval=1)
    assert m.pre_send() is True
    m.alive = False
    time.sleep(0.015)
    assert m.post_send() is False
    assert m.calls >= 2


def test_post_send_probe_does_not_unthrottle_next_case():
    m = _M(check_interval=1)
    m.pre_send()
    m.post_send()
    calls = m.calls
    m.pre_send()  # next case, inside the 0.2s window after the post probe
    assert m.calls == calls
