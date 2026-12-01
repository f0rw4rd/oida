"""DICOM operations: failed C-GET/C-STORE/C-MOVE must report success=False.

run() maps success=None -> True, so each early-return failure has to stamp
success=False + error itself. CI-safe: argument/association checks fail
before any network I/O.
"""

from __future__ import annotations

import argparse
from unittest.mock import Mock

import pytest

from tests.service_gate import require_import

require_import("pynetdicom", reason="pynetdicom not installed")

from tests.unit.dicom.test_scanner import _make_dicom_instance


def _runner(tmp_path, established=True, study_uid=""):
    args = argparse.Namespace(
        confirm=True,
        output_dir=str(tmp_path / "out"),
        study_uid=study_uid,
        series_uid="",
        dest_aet="",
        store_file=None,
        store_dir=None,
    )
    obj = _make_dicom_instance(args)
    obj.results["error"] = None
    obj.require_confirm = Mock(return_value=True)
    obj.assoc = Mock(is_established=established)
    return obj


def _failed(obj):
    """Check the failure stamp and return the error text for the caller to assert."""
    assert obj.results["success"] is False
    assert obj.results["error"]
    return obj.results["error"]


def test_get_without_uid(tmp_path):
    r = _runner(tmp_path)
    r._cget_retrieve()
    assert _failed(r) == "C-GET requires --study-uid or --series-uid"


def test_store_without_file(tmp_path):
    r = _runner(tmp_path)
    r._cstore_send()
    assert _failed(r) == "C-STORE requires --store-file or --store-dir"


def test_store_empty_dir(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    r = _runner(tmp_path)
    r.args.store_dir = str(empty)
    r._cstore_send()
    assert _failed(r) == "No DICOM files found to upload"


def test_move_without_dest(tmp_path):
    r = _runner(tmp_path, study_uid="1.2.3")
    r._cmove_request()
    assert _failed(r) == "C-MOVE requires --dest-aet (destination AE Title)"


def test_move_without_uid(tmp_path):
    r = _runner(tmp_path)
    r.args.dest_aet = "DEST"
    r._cmove_request()
    assert _failed(r) == "C-MOVE requires --study-uid or --series-uid"


@pytest.mark.parametrize("op", ["_cget_retrieve", "_cstore_send", "_cmove_request"])
def test_no_association(tmp_path, op):
    r = _runner(tmp_path, established=False)
    getattr(r, op)()
    verb = {"_cget_retrieve": "C-GET", "_cstore_send": "C-STORE", "_cmove_request": "C-MOVE"}[op]
    assert _failed(r) == f"No active association for {verb}"


def _responses(*statuses):
    return iter([(Mock(Status=s), None) for s in statuses])


@pytest.mark.parametrize(
    "op,send",
    [("_cget_retrieve", "send_c_get"), ("_cmove_request", "send_c_move")],
)
def test_retrieve_exception_fails_run(tmp_path, op, send):
    r = _runner(tmp_path, study_uid="1.2.3")
    r.args.dest_aet = "DEST"
    getattr(r.assoc, send).side_effect = RuntimeError("boom")
    getattr(r, op)()
    verb = "C-GET" if op == "_cget_retrieve" else "C-MOVE"
    assert _failed(r) == f"{verb} failed: boom"


def test_get_failure_status_fails_run(tmp_path):
    r = _runner(tmp_path, study_uid="1.2.3")
    r.assoc.send_c_get.return_value = _responses(0xC000)
    r._cget_retrieve()
    assert _failed(r) == "C-GET failed: status 0xC000"


def test_get_success_stays_success(tmp_path):
    r = _runner(tmp_path, study_uid="1.2.3")
    r.assoc.send_c_get.return_value = _responses(0xFF00, 0x0000)
    r._cget_retrieve()
    assert r.results.get("success") is not False
    assert not r.results["error"]
    assert "cget_results" in r.results["data"]
