"""`oida pcap` on a file tshark cannot read must not report success.

Regression: PcapScanner.run_scan() logged the tshark diagnostic and still
returned a non-empty results dict, so the runner's get_results() reported
success=True (rc 0) for a file that was never analyzed.
"""

import argparse
from unittest.mock import patch

from oida.protocols.pcap.scanner import PcapScanner, pcap


def _run_runner(path):
    args = argparse.Namespace(target=str(path), debug=False, verbose=0, timeout=5)
    with patch.object(
        PcapScanner,
        "_run_pyshark_pipeline",
        side_effect=Exception(
            f'tshark: The file "{path}" isn\'t a capture file in a format TShark understands.'
        ),
    ):
        return pcap(args, None, str(path)).get_results()


def test_not_a_capture_file_fails_the_run(tmp_path):
    bad = tmp_path / "garbage.pcap"
    bad.write_bytes(b"this is not a capture file at all" * 10)
    result = _run_runner(bad)
    assert result["success"] is False
    assert "isn't a capture file" in result["error"]


def test_repeated_tshark_crash_fails_the_scan(tmp_path):
    f = tmp_path / "x.pcap"
    f.write_bytes(b"\x00" * 64)
    scanner = PcapScanner(str(f), {})
    with (
        patch.object(
            PcapScanner,
            "_run_pyshark_pipeline",
            side_effect=Exception("tshark crashed (retcode 255)"),
        ),
        patch("oida.protocols.pcap.scanner.time.sleep"),
    ):
        results = scanner.run_scan()
    assert results.get("error")


def test_missing_file_scan_carries_error(tmp_path):
    scanner = PcapScanner(str(tmp_path / "nope.pcap"), {})
    assert scanner.run_scan().get("error")
