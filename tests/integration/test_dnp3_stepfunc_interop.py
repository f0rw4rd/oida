"""Interop tests: the OIDA DNP3 client against the stepfunc Rust outstation stack.

The published DNP3 mocks use yadnp3 (opendnp3). The stepfunc `dnp3` crate cannot be
redistributed (f0rw4rd/oida#90), so its mock is a local-only build that is not part of
core. Start it with ``python services.py up dnp3-stepfunc`` (cargo build, a few
minutes the first time). These tests keep covering a second, independent outstation
implementation, including Group 0 device attributes that the yadnp3 outstation cannot
serve. They skip when the service is not running, in every lane.
"""

import socket

import pytest

from tests.integration.conftest import MOCK_HOST

STEPFUNC_PORT = 20030
OUTSTATION_ADDR = 1024
DEVICE_NAME = "OIDA Stepfunc Outstation"
SERIAL = "OIDA-DNP3-STEPFUNC-001"


def _stepfunc_up() -> bool:
    try:
        with socket.create_connection((MOCK_HOST, STEPFUNC_PORT), timeout=2):
            return True
    except OSError:
        return False


pytestmark = [
    # One outstation, one master link at a time: scans from parallel
    # workers knock each other off the channel.
    pytest.mark.xdist_group("dnp3_stepfunc"),
    pytest.mark.skipif(
        not _stepfunc_up(),
        reason="dnp3-stepfunc not running (local-only mock: python services.py up dnp3-stepfunc)",
    ),
]


def _messages(result) -> str:
    return " ".join(e.get("message", "") for e in result.scan_log.events).lower()


def _scan(cli_runner, *extra):
    return cli_runner.run(
        "dnp3",
        MOCK_HOST,
        "--port",
        str(STEPFUNC_PORT),
        "--outstation-addr",
        str(OUTSTATION_ADDR),
        *extra,
        format="json",
        json_log=True,
        timeout=45,
    )


def test_stepfunc_basic_scan(cli_runner):
    """Plain scan against the stepfunc stack connects and polls."""
    result = _scan(cli_runner)
    assert result.success, f"scan failed: {result.stderr}"
    assert result.scan_log is not None
    result.scan_log.assert_has_events(min_count=1)


def test_stepfunc_device_attributes(cli_runner):
    """Group 0 attributes (served only by the stepfunc outstation) are read back."""
    result = _scan(cli_runner, "-a")
    assert result.success, f"-a failed: {result.stderr}"
    messages = _messages(result)
    assert DEVICE_NAME.lower() in messages or SERIAL.lower() in messages


def test_stepfunc_enumerate_points(cli_runner):
    result = _scan(cli_runner, "--enumerate-points")
    assert result.success, f"--enumerate-points failed: {result.stderr}"
    assert "binary" in _messages(result)
