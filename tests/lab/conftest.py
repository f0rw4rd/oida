"""Live physical-lab lane: ./scripts/run-all-tests.sh lab (or pytest tests/lab).

Needs the oida-lab clone in lab/ and the key (tools/lab/README.md). A test
names its device with a marker and gets a health-checked tools.lab.Device:

    @pytest.mark.lab_device("m241")
    def test_something(lab_device):
        host, port = lab_device.target("codesys")

    @pytest.mark.lab_device("m241", write=True)   # skipped unless allow_write

Environment:
    OIDA_LAB_STRICT=1   missing key/config/device fails instead of skipping
                        (the run-all-tests.sh lab lane sets it)
    OIDA_LAB_RECOVER=1  a device found down gets its outlet power-cycled once
                        (inside the outlet cooldown: no new cycle, just a wait).
                        Every device on that outlet goes down with it.
"""

import os

import pytest

from tools.lab import Lab, LabError


def _flag(name: str) -> bool:
    return os.environ.get(name, "") not in ("", "0")


def _unavailable(reason: str):
    if _flag("OIDA_LAB_STRICT"):
        pytest.fail(reason, pytrace=False)
    pytest.skip(reason)


@pytest.fixture(scope="session")
def lab() -> Lab:
    try:
        return Lab.load()
    except LabError as e:
        _unavailable(f"lab not available: {e}")


@pytest.fixture
def lab_device(request, lab):
    marker = request.node.get_closest_marker("lab_device")
    if marker is None or not marker.args:
        pytest.fail("lab_device needs @pytest.mark.lab_device('<device>')", pytrace=False)
    name = marker.args[0]
    if not lab.has_device(name):
        _unavailable(f"device {name!r} is not in the lab config")
    device = lab.device(name)
    if not device.enabled:
        _unavailable(f"device {name!r} is disabled in the lab config (not connected)")
    if marker.kwargs.get("write") and not device.allow_write:
        pytest.skip(f"{name}: allow_write is false in the lab config")

    health = device.health()
    if not health.ok and _flag("OIDA_LAB_RECOVER") and device.outlet is not None:
        device.recover()
        health = device.health()
    if not health.ok:
        hint = "" if _flag("OIDA_LAB_RECOVER") else " (OIDA_LAB_RECOVER=1 power-cycles it)"
        pytest.fail(f"lab device down: {health.summary()}{hint}", pytrace=False)
    return device
