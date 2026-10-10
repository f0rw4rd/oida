"""Hand-rolled --confirm refusals in protocol code must be recorded.

Several protocol scanners check ``confirm`` by hand, log "requires --confirm"
and skip the operation. Without ``logger.record_refusal`` the run kept
success=True and exited 0 although the requested action never ran.
"""

from types import SimpleNamespace
from unittest import mock

import pytest

from oida.utils.ics_logger import ICSLogger


def _logger():
    return ICSLogger(protocol="test", host="127.0.0.1", port=1)


def test_enip_cpu_stop_refusal_is_recorded():
    from oida.protocols.ethernetip.scanner import EtherNetIPScanner

    scanner = EtherNetIPScanner.__new__(EtherNetIPScanner)
    scanner.logger = _logger()
    scanner.confirm = False
    scanner.cpu_stop = True
    scanner.crash_ethernet = scanner.crash_cpu = scanner.reset_ethernet = False

    results = {}
    with mock.patch.object(EtherNetIPScanner, "_cpu_stop") as stop:
        scanner._execute_attack_commands("127.0.0.1", 44818, results)
    stop.assert_not_called()
    assert results["attacks"]["cpu_stop"] == {"error": "Missing --confirm"}
    assert scanner.logger.refusals == ["CPU STOP requires --confirm flag"]


def test_enip_cpu_stop_with_confirm_records_nothing():
    from oida.protocols.ethernetip.scanner import EtherNetIPScanner

    scanner = EtherNetIPScanner.__new__(EtherNetIPScanner)
    scanner.logger = _logger()
    scanner.confirm = True
    scanner.cpu_stop = True
    scanner.crash_ethernet = scanner.crash_cpu = scanner.reset_ethernet = False

    with mock.patch.object(EtherNetIPScanner, "_cpu_stop", return_value={"ok": 1}):
        scanner._execute_attack_commands("127.0.0.1", 44818, {})
    assert scanner.logger.refusals == []


def test_coap_put_refusal_is_stamped_and_not_sent():
    from oida.protocols.coap.cli_runner import coap

    runner = coap.__new__(coap)
    runner.logger = _logger()
    runner.args = SimpleNamespace(confirm=False, put=["/a", "1"])
    runner.results = {"success": None, "error": None, "data": {}}
    runner._scan_results = {}
    runner.conn = object()
    runner._do_write = mock.MagicMock()

    runner._execute_features()

    runner._do_write.assert_not_called()
    assert runner.results["success"] is False
    assert runner.results["data"]["refused"] == "--put requires --confirm flag"


def test_snmp_community_brute_refusal_is_recorded():
    from oida.protocols.snmp import scanner as sc

    scanner = sc.SNMPScanner.__new__(sc.SNMPScanner)
    scanner.logger = _logger()
    scanner.confirm_brute = False
    # BruteForceMixin fail-closed gate
    assert scanner._brute_communities() == []
    assert scanner.logger.refusals == ["Community brute-force requires --confirm"]


def test_iec104_write_without_confirm_is_recorded():
    from oida.protocols.iec104.scanner import IEC104Scanner

    scanner = IEC104Scanner.__new__(IEC104Scanner)
    scanner.logger = _logger()
    scanner.confirm_dangerous = False
    scanner.write_value = "1"
    scanner.test_command_ioa = 1
    result = scanner._test_commands(None, None)
    assert result["error"] == "Missing --confirm"
    assert scanner.logger.refusals == [
        "--test-commands requires --confirm flag (transmits live commands)"
    ]


def test_mms_test_write_refusal_is_recorded():
    mms = pytest.importorskip("oida.protocols.mms")
    cls = mms.MMSScanner
    scanner = cls.__new__(cls)
    scanner.logger = _logger()
    scanner.confirm = False
    scanner.read_only = False
    out = scanner._test_write_access(None, {})
    assert out["total_tested"] == 0
    assert scanner.logger.refusals == [
        "--test-write requires --confirm flag (DANGEROUS: issues live writes)"
    ]
