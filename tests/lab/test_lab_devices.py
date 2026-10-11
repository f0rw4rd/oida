"""Every configured lab device answers its health checks."""

import pytest


@pytest.mark.lab_device("m241")
def test_m241_runtime_reachable(lab_device):
    assert lab_device.health().ok


def test_every_device_healthy(lab):
    down = [h.summary() for h in lab.health() if not h.ok]
    assert not down, "\n".join(down)
