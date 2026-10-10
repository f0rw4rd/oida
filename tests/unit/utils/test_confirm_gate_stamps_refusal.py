"""require_confirm() must stamp a refusal on the result envelope.

Callers return right after a refusal. When the gate only logged, the result
kept success=None, run() mapped that to True, and a refused write/control
operation exited 0 as a success (modbus --mask-write/--atomic-rw/--raw-fc,
fhir create/delete, enip cpu-stop, hart, coap, mqtt, mms, tase2, profinet,
opcua, snmp).
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

from oida.utils.confirm_gate import ConfirmGateMixin


class _Runner(ConfirmGateMixin):
    def __init__(self, confirm=False, results=None):
        self.args = SimpleNamespace(confirm=confirm)
        self.logger = MagicMock()
        self.results = (
            results if results is not None else {"success": None, "error": None, "data": {}}
        )


def test_refusal_stamps_failure_and_reason():
    runner = _Runner()
    assert runner.require_confirm("--write-value") is False
    assert runner.results["success"] is False
    assert (
        runner.results["error"] == "refused: --write-value requires --confirm (dangerous operation)"
    )
    assert (
        runner.results["data"]["refused"]
        == "--write-value requires --confirm (dangerous operation)"
    )


def test_detail_message_becomes_the_reason():
    runner = _Runner()
    runner.require_confirm("--raw-fc", detail="--raw-fc sends arbitrary FCs - requires --confirm")
    assert runner.results["data"]["refused"] == "--raw-fc sends arbitrary FCs - requires --confirm"


def test_first_refusal_and_existing_error_are_kept():
    runner = _Runner(results={"success": None, "error": "connect timeout", "data": {}})
    runner.require_confirm("--a")
    runner.require_confirm("--b")
    assert runner.results["error"] == "connect timeout"
    assert runner.results["data"]["refused"].startswith("--a ")


def test_confirmed_action_leaves_result_untouched():
    runner = _Runner(confirm=True)
    assert runner.require_confirm("--write-value") is True
    assert runner.results == {"success": None, "error": None, "data": {}}


def test_layer1_results_without_envelope_are_not_touched():
    # Layer-1 BaseScanner results have no success key; don't invent one.
    runner = _Runner(results={"hosts": [], "services": []})
    runner.require_confirm("--x")
    assert runner.results == {"hosts": [], "services": []}
