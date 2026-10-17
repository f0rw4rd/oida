"""TASE.2 action failures must stamp success=False (run() maps None -> True)."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from oida.protocols.tase2.cli_runner import tase2

pytestmark = pytest.mark.core


def _runner(**action):
    obj = tase2.__new__(tase2)
    obj.logger = Mock()
    obj.results = {"success": None, "data": {}}
    obj.args = SimpleNamespace(port=102, confirm=True, quiet=True, **action)
    obj.scanner = Mock()
    obj.conn = Mock()
    return obj


@pytest.mark.parametrize(
    "action",
    [
        {"read_point": "bad"},
        {"write_point": "Nope/Nothing"},
        {"write_point": "Dom/Pt:abc"},
        {"send_command": "Dom:1"},
        {"operate_device": "Dom/Dev:x"},
        {"enable_rbe": "bad"},
        {"read_message": "Dom/Store"},
    ],
)
def test_bad_spec_stamps_failure(action):
    obj = _runner(**action)
    obj._execute_action()
    assert obj.results["success"] is False
    assert obj.results["error"]


def test_read_exception_stamps_failure():
    obj = _runner(read_point="Dom/Pt")
    obj.conn.read_point.side_effect = RuntimeError("boom")
    obj._execute_action()
    assert obj.results["success"] is False
    assert "boom" in obj.results["error"]


def test_write_exception_stamps_failure():
    obj = _runner(write_point="Dom/Pt:1")
    obj.conn.write_point.side_effect = RuntimeError("denied")
    obj._execute_action()
    assert obj.results["success"] is False
    assert "denied" in obj.results["error"]


def test_set_tag_scanner_false_stamps_failure():
    obj = _runner(set_tag="Dom/Dev:1")
    obj.scanner.set_tag.return_value = False
    obj._execute_action()
    assert obj.results["success"] is False


def test_valid_read_does_not_stamp_failure():
    obj = _runner(read_point="Dom/Pt")
    obj.conn.read_point.return_value = Mock(value=1.0, quality="VALID", point_type="REAL")
    obj._execute_action()
    assert obj.results["success"] is None
    assert "error" not in obj.results
    assert obj.results["data"]["action_result"]["value"] == 1.0
