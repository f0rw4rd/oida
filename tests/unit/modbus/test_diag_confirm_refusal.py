"""--diag clear|restart without --confirm must fail the run.

The guard lived in the Layer-1 scanner and only logged, so the refused run
still reported success=True with exit 0. The runner now gates the mutating
subfunctions with require_confirm (which stamps the refusal) and drops them
before the scanner runs; read-only subtests still run.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

from oida.protocols.modbus.mixins.diagnostics import DiagnosticsMixin
from oida.utils.confirm_gate import ConfirmGateMixin


class _DiagRunner(ConfirmGateMixin, DiagnosticsMixin):
    def __init__(self, confirm=False):
        self.args = SimpleNamespace(confirm=confirm, diag_data=None)
        self.logger = MagicMock()
        self.results = {"success": None, "error": None, "data": {}}
        self.scanner = MagicMock()
        self.scanner._run_diagnostics.return_value = {"supported": True}
        self.conn = object()


def test_mutating_subtests_refused_and_stamped():
    runner = _DiagRunner()
    runner._handle_diagnostics("clear,restart")
    runner.scanner._run_diagnostics.assert_not_called()
    assert runner.results["success"] is False
    assert "--diag clear" in runner.results["data"]["refused"]


def test_read_only_subtests_still_run_when_one_is_refused():
    runner = _DiagRunner()
    runner._handle_diagnostics("echo,clear")
    assert runner.scanner._run_diagnostics.call_args.args[1] == "echo"
    assert runner.results["success"] is False


def test_confirmed_mutating_subtests_reach_the_scanner():
    runner = _DiagRunner(confirm=True)
    runner._handle_diagnostics("clear,restart")
    assert runner.scanner._run_diagnostics.call_args.args[1] == "clear,restart"
    assert runner.results["success"] is None
