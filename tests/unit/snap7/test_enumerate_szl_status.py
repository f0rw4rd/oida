"""--enumerate-szl with every SZL read failing must fail the run (S10)."""

import argparse
from pathlib import Path
from unittest import mock

import pytest

from oida.loader import ProtocolLoader
from oida.protocols.snap7 import cli_runner as C

pytestmark = pytest.mark.core


def _parse(argv):
    loader = ProtocolLoader(str(Path(C.__file__).parents[1]))
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="protocol")
    std = argparse.ArgumentParser(add_help=False)
    std.add_argument("--debug", action="store_true")
    loader.load_proto_args("snap7").proto_args(sub, [std])
    return sub.choices["snap7"].parse_args(argv)


def _run(conn):
    args = _parse(["127.0.0.1", "--enumerate-szl"])
    with (
        mock.patch.object(C.Snap7Scanner, "connect", return_value=conn),
        mock.patch.object(C.Snap7Scanner, "_get_cpu_info", return_value={}),
        mock.patch.object(C.Snap7Scanner, "_get_plc_status", return_value={}),
        mock.patch.object(C.Snap7Scanner, "disconnect"),
    ):
        return C.s7(args, None, "127.0.0.1").get_results()


def test_all_szl_reads_failing_fails_the_run():
    conn = mock.MagicMock()
    conn.read_szl.side_effect = RuntimeError("function not available")
    r = _run(conn)
    assert r["success"] is False
    assert r["data"]["action_result"]["error"] == "every SZL read failed"


def test_one_szl_read_succeeding_keeps_success():
    conn = mock.MagicMock()

    def read_szl(szl_id, index):
        if szl_id == 0x001C:
            return b"\x00" * 8
        raise RuntimeError("function not available")

    conn.read_szl.side_effect = read_szl
    with mock.patch(
        "oida.protocols.snap7.szl_parser.SZLParser.parse",
        return_value={"szl_id": "0x1c", "module": "6ES7"},
    ):
        r = _run(conn)
    assert r["success"] is True
