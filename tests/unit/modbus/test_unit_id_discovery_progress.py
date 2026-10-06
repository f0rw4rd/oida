"""Regression test for the forced progress line in unit ID discovery (#68).

``oida modbus --discover-units`` built its ProgressTracker with ``show=True``,
bypassing the 3-second auto-show threshold, so even a scan finishing in
milliseconds printed a closing ``Progress: 2/2 (100.0%)`` line. The fix drops
the forced ``show`` and lets the threshold decide (same treatment the
function-code scan already gives its non-verbose path).

The test drives ``_discover_units`` with a fake client over a range whose
responses vary (so gateway detection is skipped and the full scan loop runs),
with a logger that records every progress call. A fast scan must produce no
progress output; a genuinely slow one (simulated by rewinding the tracker's
start time) must.
"""

from __future__ import annotations

from typing import Any, List, Tuple

import pytest

from oida.protocols.modbus.scanner_mixins.discovery import ScannerDiscoveryMixin

pytestmark = pytest.mark.core


class _FakeResult:
    def __init__(self, registers: List[int]):
        self.registers = registers

    def isError(self) -> bool:
        return False


class _VaryingClient:
    """Client whose register values differ per unit ID.

    Identical responses across >= 3 samples make _discover_units take the
    gateway shortcut before the full scan; varying values force Phase 2,
    where the ProgressTracker under test lives.
    """

    def read_holding_registers(self, address: int, count: int = 1, device_id: int = 0):
        return _FakeResult([device_id % 7])


class _RecordingLogger:
    """Duck-typed stand-in for ICSLogger recording progress/display calls."""

    def __init__(self):
        self.progress_calls: List[Tuple[Any, ...]] = []
        self.displays: List[str] = []

    def progress(self, *args, **kwargs):
        self.progress_calls.append(args)

    def display(self, msg, *args, **kwargs):
        self.displays.append(msg % args if args else msg)

    def debug(self, msg, *args, **kwargs):
        pass

    def info(self, msg, *args, **kwargs):
        pass

    def warning(self, msg, *args, **kwargs):
        pass

    def fail(self, msg, *args, **kwargs):
        pass


class _MixinHarness(ScannerDiscoveryMixin):
    """Just the discovery mixin, with the attrs it reads off the scanner."""

    def __init__(self, unit_range: str, logger):
        self.unit_range = unit_range
        self.logger = logger


def _run_discovery(unit_range: str = "1-50"):
    logger = _RecordingLogger()
    harness = _MixinHarness(unit_range, logger)
    units = harness._discover_units(_VaryingClient())
    return units, logger


def test_fast_unit_scan_prints_no_progress_line():
    units, logger = _run_discovery("1-50")

    assert units, "scan should find active units (fake client answers all)"
    assert not logger.progress_calls, (
        f"a scan finishing in milliseconds must not print a progress line, "
        f"got {logger.progress_calls}"
    )


def test_slow_unit_scan_still_prints_progress_line():
    """Guard against over-suppression: past the threshold, progress shows.

    Simulates a slow scan by rewinding the tracker start time before each
    update via a monkeypatched ProgressTracker - the mixin imports it inside
    the method from oida.utils, so patch there.
    """
    from oida.utils import protocol_helpers

    real_init = protocol_helpers.ProgressTracker.__init__

    def rewound_init(self, *args, **kwargs):
        import time as _time

        real_init(self, *args, **kwargs)
        self.start = _time.time() - 10  # pretend the scan began 10s ago
        self.last = self.start

    protocol_helpers.ProgressTracker.__init__ = rewound_init
    try:
        units, logger = _run_discovery("1-50")
    finally:
        protocol_helpers.ProgressTracker.__init__ = real_init

    assert logger.progress_calls, (
        "a scan running past the threshold must still print progress lines"
    )


def test_gateway_mode_shortcut_still_works():
    """Identical responses across samples must take the gateway path.

    Guards that the fix did not disturb Phase 1: >= 3 identical sample
    responses return a gateway_mode result without the full scan.
    """

    class _UniformClient:
        def read_holding_registers(self, address: int, count: int = 1, device_id: int = 0):
            return _FakeResult([42])

    logger = _RecordingLogger()
    harness = _MixinHarness("1-247", logger)
    result = harness._discover_units(_UniformClient())

    assert result.get("gateway_mode") is True, f"expected gateway detection, got {result!r}"
