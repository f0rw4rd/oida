"""A failed --knxproj operation must stamp success=False.

run() maps success=None -> True, so the parse-error / password-protected /
wordlist-miss paths of _handle_knxproj used to report a false positive.
No network: synthetic zips in tmp_path, runner built via __new__.
"""

import argparse
import zipfile
from unittest.mock import MagicMock, patch


from oida.protocols.knx.cli_runner import knx as KnxConn


def _runner(path, **over):
    c = KnxConn.__new__(KnxConn)
    c.logger = MagicMock()
    ns = {
        "knxproj": str(path),
        "knxproj_info": False,
        "knxproj_hash": False,
        "knxproj_fast": False,
        "knxproj_password": None,
        "knxproj_wordlist": None,
    }
    ns.update(over)
    c.args = argparse.Namespace(**ns)
    c.results = {"success": None, "error": None, "data": {}}
    return c


def _protected_zip(path):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("P-0001.signature", "x")
        zf.writestr("P-0001.zip", "not really encrypted")
    return path


def test_garbage_zip_is_parse_failure(tmp_path):
    p = tmp_path / "bad.knxproj"
    p.write_bytes(b"this is not a zip")
    c = _runner(p)
    assert c._handle_knxproj() is True
    assert c.results["success"] is False
    assert "Failed to parse project" in c.results["error"]


def test_password_protected_without_secret_fails(tmp_path):
    c = _runner(_protected_zip(tmp_path / "prot.knxproj"))
    assert c._handle_knxproj() is True
    assert c.results["success"] is False
    assert c.results["error"] == "Project is password protected"


def test_wordlist_miss_fails(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("a\nb\n")
    c = _runner(_protected_zip(tmp_path / "prot.knxproj"), knxproj_wordlist=str(wl))
    with patch("oida.protocols.knx.cli_runner.crack_knxproj", return_value=None):
        assert c._handle_knxproj() is True
    assert c.results["success"] is False
    assert c.results["error"] == "Password not found in wordlist"


def test_invalid_password_fails(tmp_path):
    c = _runner(_protected_zip(tmp_path / "prot.knxproj"), knxproj_password="nope")
    with patch(
        "oida.protocols.knx.cli_runner.parse_knxproj", side_effect=ValueError("Invalid password")
    ):
        assert c._handle_knxproj() is True
    assert c.results["success"] is False
    assert c.results["error"] == "Invalid password"


def test_valid_project_still_unstamped(tmp_path):
    """Control: a successful parse leaves success for run() to map to True."""
    c = _runner(_protected_zip(tmp_path / "prot.knxproj"), knxproj_password="pw")
    with (
        patch("oida.protocols.knx.cli_runner.parse_knxproj", return_value={"ok": 1}),
        patch("oida.protocols.knx.cli_runner.display_knxproj_data"),
    ):
        assert c._handle_knxproj() is True
    assert c.results["success"] is None
    assert c.results["data"]["knxproj"] == {"ok": 1}


def test_missing_file_still_fails(tmp_path):
    c = _runner(tmp_path / "nope.knxproj")
    assert c._handle_knxproj() is True
    assert c.results["success"] is False
