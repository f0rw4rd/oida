"""Round-2 review: NTP custom monitors must keep --restart-command armed."""

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.ntp import NTPFuzzer


def test_ntp_custom_monitors_armed_with_restart_command():
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=123)
    cfg.restart_command = ["x"]
    fz = NTPFuzzer(cfg)
    got = {type(m).__name__: m.restart_command for m in fz.monitor.monitors}
    assert got == {"PingMonitor": ["x"], "NTPHealthMonitor": ["x"]}
