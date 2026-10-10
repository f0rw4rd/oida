"""--summary: per-protocol interaction counts replace the console table.

The flag is console-only: the Protocol Interactions table must still reach
results["tables"] and the file export, and the other console output
(-s/--stats, -A/--assets, per-listener device lines) must be unaffected.
"""

import json
import re

from oida.cli import export_results
from oida.protocols.pcap.proto_args import proto_args
from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

MODBUS_PCAP = FIXTURES_ROOT / "modbus" / "cisagov_modbus_example.pcap"
HTTP_NTLM_PCAP = FIXTURES_ROOT / "http" / "bruteshark_http_ntlm.pcap"

_COUNT_LINE = re.compile(r"\b([A-Z0-9_]+): (\d+) interactions\b")


def _run(capsys, pcap, **args):
    _skip_unless_exists(pcap)
    results = PcapScanner(str(pcap), args=args).run_scan()
    return results, capsys.readouterr().out


def _interaction_table(results):
    tables = [t for t in results.get("tables", []) if "Protocol Interactions" in t["title"]]
    assert len(tables) == 1, [t["title"] for t in results.get("tables", [])]
    return tables[0]


class TestSummaryArg:
    def test_summary_parses_and_defaults_off(self):
        import argparse

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="protocol")
        proto_args(sub, [])
        assert parser.parse_args(["pcap", "x.pcap"]).summary is False
        assert parser.parse_args(["pcap", "x.pcap", "--summary"]).summary is True


@requires_pyshark
class TestSummaryConsole:
    def test_summary_replaces_table_with_count_line(self, capsys):
        results, out = _run(capsys, MODBUS_PCAP, protocols="modbus", summary=True)
        assert "Protocol Interactions" not in out
        table = _interaction_table(results)
        assert f"MODBUS: {len(table['rows'])} interactions" in out
        assert "modbus: 2 devices" in out

    def test_without_summary_table_is_printed(self, capsys):
        _, out = _run(capsys, MODBUS_PCAP, protocols="modbus")
        assert "Protocol Interactions (" in out
        assert not _COUNT_LINE.search(out)

    def test_summary_lines_sorted_by_count_desc(self, capsys):
        results, out = _run(capsys, HTTP_NTLM_PCAP, protocols="http,ntlm", summary=True)
        counts = [(p, int(n)) for p, n in _COUNT_LINE.findall(out)]
        assert {p for p, _ in counts} == {"HTTP", "NTLM"}
        assert [n for _, n in counts] == sorted((n for _, n in counts), reverse=True)
        assert sum(n for _, n in counts) == len(_interaction_table(results)["rows"])

    def test_stats_and_assets_still_print_with_summary(self, capsys):
        _, out = _run(
            capsys, MODBUS_PCAP, protocols="modbus", summary=True, stats=True, assets=True
        )
        assert "Protocol Interactions" not in out
        assert "Discovered Assets" in out
        assert "Traffic Statistics" in out
        assert "Protocol Hierarchy" in out

    def test_summary_export_still_contains_interactions(self, capsys, tmp_path):
        results, _ = _run(capsys, MODBUS_PCAP, protocols="modbus", summary=True)
        n_rows = len(_interaction_table(results)["rows"])
        assert n_rows > 0
        export_results(
            [{"host": "", "protocol": "pcap", "success": True, "data": results}],
            str(tmp_path),
            "json",
            protocol_name="pcap",
        )
        files = list(tmp_path.glob("*interactions*.json"))
        assert len(files) == 1, list(tmp_path.iterdir())
        exported = json.loads(files[0].read_text())
        assert len(exported) == n_rows
