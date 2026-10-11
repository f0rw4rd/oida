"""Summary by default: per-protocol interaction lines replace the console table.

--interactions restores the full table; --summary is accepted as a no-op so
existing commands keep working. The switch is console-only: the Protocol Interactions table must still reach
results["tables"] and the file export, and the other console output
(-s/--stats, -A/--assets, per-listener device lines) must be unaffected.
"""

import json
import re

from oida.cli import export_results
from oida.protocols.pcap.proto_args import proto_args
from oida.pcap.pyshark_base import ProtocolInteraction
from oida.protocols.pcap.scanner import PcapScanner, _summarize_interactions

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

MODBUS_PCAP = FIXTURES_ROOT / "modbus" / "cisagov_modbus_example.pcap"
HTTP_NTLM_PCAP = FIXTURES_ROOT / "http" / "bruteshark_http_ntlm.pcap"

_COUNT_LINE = re.compile(r"\b([A-Z0-9_]+): (\d+) interactions\b")
_MODBUS_LINE = re.compile(
    r"MODBUS: (\d+) interactions \((\d+) req, (\d+) clients? -> (\d+) servers?\)"
    r" - (\d+) writes? - (.+)"
)


def _run(capsys, pcap, **args):
    _skip_unless_exists(pcap)
    results = PcapScanner(str(pcap), args=args).run_scan()
    return results, capsys.readouterr().out


def _interaction_table(results):
    tables = [t for t in results.get("tables", []) if "Protocol Interactions" in t["title"]]
    assert len(tables) == 1, [t["title"] for t in results.get("tables", [])]
    return tables[0]


class TestSummaryArg:
    def test_interactions_opt_in_and_summary_still_parses(self):
        import argparse

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="protocol")
        proto_args(sub, [])
        assert parser.parse_args(["pcap", "x.pcap"]).interactions is False
        assert parser.parse_args(["pcap", "x.pcap", "--interactions"]).interactions is True
        assert parser.parse_args(["pcap", "x.pcap", "--summary"]).summary is True


@requires_pyshark
class TestSummaryConsole:
    def test_summary_replaces_table_with_count_line(self, capsys):
        results, out = _run(capsys, MODBUS_PCAP, protocols="modbus", summary=True)
        assert "Protocol Interactions" not in out
        table = _interaction_table(results)
        assert f"MODBUS: {len(table['rows'])} interactions" in out
        # Pinned by the fixture: 24 request/response pairs, 9 writes over 2 sessions.
        m = _MODBUS_LINE.search(out)
        assert m, out
        assert m.groups()[:5] == ("48", "24", "2", "2", "9")
        assert m.group(6).startswith("Read Holding Registers 3, ")
        assert m.group(6).endswith(", 17 other")
        assert "modbus: 2 devices" in out

    def test_summary_is_the_default(self, capsys):
        results, out = _run(capsys, MODBUS_PCAP, protocols="modbus")
        assert "Protocol Interactions" not in out
        assert f"MODBUS: {len(_interaction_table(results)['rows'])} interactions" in out

        assert "Full interactions table: --interactions" in out

    def test_interactions_flag_prints_the_table(self, capsys):
        _, out = _run(capsys, MODBUS_PCAP, protocols="modbus", interactions=True)
        assert "Protocol Interactions (" in out
        assert not _COUNT_LINE.search(out)
        assert "Full interactions table: --interactions" not in out

    def test_interactions_wins_over_summary(self, capsys):
        _, out = _run(capsys, MODBUS_PCAP, protocols="modbus", interactions=True, summary=True)
        assert "Protocol Interactions (" in out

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


def _ix(proto, op, direction="request", src="10.0.0.1", dst="10.0.0.2"):
    return ProtocolInteraction(
        timestamp="0",
        src_ip=src,
        dst_ip=dst,
        direction=direction,
        operation=op,
        protocol=proto,
    )


def _pairs(proto, op, n, src="10.0.0.1", dst="10.0.0.2"):
    """n request/response pairs for one operation."""
    out = []
    for _ in range(n):
        out.append(_ix(proto, op, "request", src, dst))
        out.append(_ix(proto, op, "response", dst, src))
    return out


class _WriteListener:
    """A listener classifying writes; ``controls`` adds a control getter too."""

    def __init__(self, writes=(), controls=None):
        self._writes = list(writes)
        if controls is not None:
            self.get_control_operations = lambda: [{"control_count": c} for c in controls]

    def get_write_operations(self):
        return [{"client": "a", "server": "b", "write_count": w} for w in self._writes]


class _PlainListener:
    """A listener without write/control classification."""


class TestSummarizeInteractions:
    def test_full_line_format(self):
        ixs = (
            _pairs("MODBUS", "Read Holding Registers", 18)
            + _pairs("MODBUS", "Write Single Register", 4, src="10.0.0.9")
            + _pairs("MODBUS", "Read Coils", 2)
            + _pairs("MODBUS", "Report Slave ID", 2)
            + _pairs("MODBUS", "Diagnostics", 1)
        )
        listeners = {"MODBUS": _WriteListener(writes=[3, 1], controls=[1])}
        assert _summarize_interactions(ixs, listeners) == [
            "MODBUS: 54 interactions (27 req, 2 clients -> 1 server) - 4 writes, 1 control"
            " - Read Holding Registers 18, Write Single Register 4, Read Coils 2, 3 other"
        ]

    def test_operations_count_requests_only(self):
        ixs = _pairs("X", "Read", 2) + [_ix("X", "Exception", "response")] * 5
        (line,) = _summarize_interactions(ixs, {})
        assert line == "X: 9 interactions (2 req, 1 client -> 1 server) - Read 2"

    def test_other_counts_interactions_not_distinct_ops(self):
        ixs = (
            [_ix("X", "A")] * 5
            + [_ix("X", "B")] * 4
            + [_ix("X", "C")] * 3
            + [_ix("X", "D")] * 2
            + [_ix("X", "E")] * 2
        )
        (line,) = _summarize_interactions(ixs, {})
        assert line.endswith(" - A 5, B 4, C 3, 4 other")

    def test_no_other_when_three_or_fewer_ops(self):
        ixs = [_ix("X", "A")] * 2 + [_ix("X", "B")] * 2 + [_ix("X", "C")]
        (line,) = _summarize_interactions(ixs, {})
        assert line.endswith(" - A 2, B 2, C 1")
        assert "other" not in line

    def test_op_ties_break_by_name(self):
        ixs = [_ix("X", n) for n in ("D", "C", "B", "A")]
        (line,) = _summarize_interactions(ixs, {})
        assert line.endswith(" - A 1, B 1, C 1, 1 other")

    def test_verbose_lists_every_operation(self):
        ixs = [_ix("X", n) for n in ("A", "B", "C", "D", "E")]
        (line,) = _summarize_interactions(ixs, {}, verbose=True)
        assert line.endswith(" - A 1, B 1, C 1, D 1, E 1")
        assert "other" not in line

    def test_write_getter_returning_nothing_shows_zero(self):
        (line,) = _summarize_interactions(_pairs("M", "Read", 1), {"M": _WriteListener()})
        assert " - 0 writes - " in line
        assert "control" not in line

    def test_control_only_listener(self):
        plain = _PlainListener()
        plain.get_control_operations = lambda: [{"control_count": 2}, {"control_count": 3}]
        (line,) = _summarize_interactions(_pairs("D", "Operate", 1), {"D": plain})
        assert line == "D: 2 interactions (1 req, 1 client -> 1 server) - 5 control - Operate 1"

    def test_no_getter_omits_segment(self):
        (line,) = _summarize_interactions(_pairs("H", "GET", 2), {"H": _PlainListener()})
        assert line == "H: 4 interactions (2 req, 1 client -> 1 server) - GET 2"
        (line,) = _summarize_interactions(_pairs("H", "GET", 2), {})
        assert line == "H: 4 interactions (2 req, 1 client -> 1 server) - GET 2"

    def test_singular_write(self):
        (line,) = _summarize_interactions(_pairs("M", "W", 1), {"M": _WriteListener([1])})
        assert " - 1 write - " in line

    def test_no_requests_drops_peers_and_counts_all(self):
        ixs = [_ix("SSDP", "NOTIFY", "response")] * 3 + [_ix("SSDP", "M-SEARCH", "response")]
        (line,) = _summarize_interactions(ixs, {})
        assert line == "SSDP: 4 interactions (0 req) - NOTIFY 3, M-SEARCH 1"

    def test_plural_peers(self):
        ixs = [
            _ix("X", "R", src="10.0.0.1", dst="10.0.1.1"),
            _ix("X", "R", src="10.0.0.2", dst="10.0.1.2"),
            _ix("X", "R", src="10.0.0.2", dst="10.0.1.3"),
        ]
        (line,) = _summarize_interactions(ixs, {})
        assert "(3 req, 2 clients -> 3 servers)" in line

    def test_sorted_by_count_desc_then_name(self):
        ixs = [_ix("B", "op")] * 2 + [_ix("A", "op")] * 2 + [_ix("C", "op")] * 5
        lines = _summarize_interactions(ixs, {})
        assert [ln.split(":")[0] for ln in lines] == ["C", "A", "B"]

    def test_skip_operations_left_out_of_ranking(self):
        # ENIP records the encapsulation command and the CIP service it carries
        # for the same packet; the ranking must show the CIP services.
        listener = type("L", (), {"SUMMARY_SKIP_OPERATIONS": frozenset({"SendUnitData"})})()
        ixs = (
            _pairs("ENIP", "SendUnitData", 9)
            + _pairs("ENIP", "Execute_PCCC", 5)
            + _pairs("ENIP", "Read_Tag", 4)
        )
        (line,) = _summarize_interactions(ixs, {"ENIP": listener})
        assert line == (
            "ENIP: 36 interactions (18 req, 1 client -> 1 server) - Execute_PCCC 5, Read_Tag 4"
        )

    def test_skip_only_protocol_keeps_them(self):
        listener = type("L", (), {"SUMMARY_SKIP_OPERATIONS": frozenset({"SendUnitData"})})()
        (line,) = _summarize_interactions(_pairs("ENIP", "SendUnitData", 3), {"ENIP": listener})
        assert line.endswith(" - SendUnitData 3")

    def test_enip_listener_skips_its_envelopes(self):
        from oida.pcap.enip import EtherNetIPPassiveListener

        assert {
            "SendUnitData",
            "SendRRData",
        } <= EtherNetIPPassiveListener.SUMMARY_SKIP_OPERATIONS

    def test_iec104_listener_skips_link_bookkeeping(self):
        from oida.pcap.iec104 import IEC104PassiveListener

        skip = IEC104PassiveListener.SUMMARY_SKIP_OPERATIONS
        assert {"S-frame (ACK)", "TESTFR act", "TESTFR con"} <= skip
        assert not {"STARTDT act", "STOPDT act"} & skip
