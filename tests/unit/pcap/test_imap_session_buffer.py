"""IMAP AUTHENTICATE PLAIN / CRAM-MD5 must be extracted from real captures.

The session buffer concatenated imap.request, imap.response and imap.line
for each packet (imap.line repeats the request), so the regexes expecting
``AUTHENTICATE ..\\r\\n+ <challenge>\\r\\n<response>\\r\\n`` never matched.
The buffer is now rebuilt from each packet's ``imap.line`` in packet order.
"""

import base64
import os
import shutil

import pytest

from tests.service_gate import require_service

pytestmark = [pytest.mark.unit]

_TESTS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_FIXDIR = os.path.join(_TESTS_DIR, "fixtures", "pcap", "imap")

try:
    import pyshark

    _HAVE_PYSHARK = bool(shutil.which("tshark"))
except Exception:
    _HAVE_PYSHARK = False


def _run_fixture(name):
    from oida.pcap.imap import IMAPPassiveListener

    if not _HAVE_PYSHARK:
        require_service("pyshark/tshark not available")
    path = os.path.join(_FIXDIR, name)
    cap = pyshark.FileCapture(input_file=path, display_filter="imap", use_ek=True)
    packets = list(cap)
    cap.close()
    listener = IMAPPassiveListener(interface="lo", timeout=1)
    for pkt in packets:
        listener.process_packet(pkt)
    return listener


def test_cram_md5_fixture_yields_hashcat_line():
    listener = _run_fixture("bruteshark_imap_cram_md5.pcap")
    creds = [c for c in listener.credentials if c.auth_method == "CRAM-MD5"]
    assert len(creds) == 1
    assert creds[0].username == "hemmingway"
    hashes = listener.get_hashcat_hashes()
    assert hashes == [
        "$cram_md5$PDY3ODgzMTMwNDUyNDg0MTEuMTEzOTI3NTYyMkBsaW51cy5pbnMuY29tPg=="
        "$aGVtbWluZ3dheSAyOWYyMGI2NjkzNDdhYTA4MTc0OTA2NWQ5MDNhNDllNA=="
    ]
    rows = listener._collect_credentials()
    assert rows and rows[0][5] == hashes[0]


def test_auth_plain_fixture_yields_credential():
    listener = _run_fixture("bruteshark_imap_auth_plain.pcap")
    creds = [c for c in listener.credentials if c.auth_method == "PLAIN"]
    assert creds
    blob = base64.b64decode("AGRpZ2l0YWxpbnZlc3RpZ2F0b3JAbmV0d29ya3NpbXMuY29tAG5hcGllcjEyMw==")
    _, user, pw = blob.decode().split("\x00")
    assert (creds[0].username, creds[0].password) == (user, pw)
