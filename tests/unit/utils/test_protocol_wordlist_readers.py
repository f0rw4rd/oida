"""Protocol-side wordlist readers take operator lines literally.

fhir (--user-file/--pass-file/--wordlist), mqtt (--credentials/--wordlist)
and knx (.knxproj cracker) each hand-rolled ``line.strip()`` reading, so a
space-padded or '#'-prefixed password in the file was altered or dropped
(knx also opened with errors="ignore", deleting non-UTF-8 bytes).
"""

from concurrent.futures import Future
from unittest.mock import MagicMock, Mock, patch

from tests.unit.fhir.test_security_mixin import MockSecurityHost


def _fhir_load(**kw):
    host = MockSecurityHost(**kw)
    with patch(
        "oida.protocols.fhir.mixins.security.validate_credential_path",
        side_effect=lambda p: p,
    ):
        return host._load_credentials()


def test_fhir_pass_file_is_literal(tmp_path):
    f = tmp_path / "pw.txt"
    f.write_bytes(b"#1234\n  padded  \nplain\n")

    _, passwords = _fhir_load(pass_file=str(f))

    assert passwords == ["#1234", "  padded  ", "plain"]


def test_fhir_user_file_is_literal(tmp_path):
    f = tmp_path / "users.txt"
    f.write_bytes(b"#svc\n admin\n")

    usernames, _ = _fhir_load(user_file=str(f))

    assert usernames == ["#svc", " admin"]


def test_fhir_wordlist_pairs_keep_padding(tmp_path):
    f = tmp_path / "pairs.txt"
    f.write_bytes(b"admin: pad \n#u:#p\n")

    usernames, passwords = _fhir_load(wordlist=str(f))

    assert usernames == ["admin", "#u"]
    assert passwords == [" pad ", "#p"]


@patch("oida.protocols.mqtt.scanner.paho_enums", MagicMock())
@patch("oida.protocols.mqtt.scanner.paho_client", MagicMock())
def test_mqtt_wordlist_and_credentials_files_are_literal(tmp_path):
    from oida.protocols.mqtt.scanner import MQTTScanner

    wl = tmp_path / "wl.txt"
    wl.write_bytes(b"#1234\n  padded  \n")
    cf = tmp_path / "creds.txt"
    cf.write_bytes(b"u: p \n#u:#p\n")
    args = {
        "rhost": "127.0.0.1",
        "rport": 1883,
        "brute": True,
        "brute-rate": 0,
        "wordlist": str(wl),
        "credentials": str(cf),
        "username": "bob",
    }
    scanner = MQTTScanner(args)
    seen = []

    def fake(u, p):
        seen.append((u, p))
        return False

    scanner._test_credentials = fake

    scanner._brute_force_credentials()

    assert seen == [("u", " p "), ("#u", "#p"), ("bob", "#1234"), ("bob", "  padded  ")]


def test_knx_wordlist_is_literal_and_keeps_non_utf8(tmp_path):
    from oida.protocols.knx import ets

    wl = tmp_path / "wl.txt"
    wl.write_bytes(b"#1234\n pad \nca\xe9\n")
    tried = []

    class FakeExecutor:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def submit(self, fn, item):
            tried.append(item[1])
            fut = Future()
            fut.set_result(None)
            return fut

    with (
        patch.object(ets, "ProcessPoolExecutor", FakeExecutor),
        patch.object(ets, "Manager", MagicMock()),
    ):
        ets.crack_knxproj("x.knxproj", str(wl), logger=Mock(), info={}, use_fast_mode=False)

    # errors="ignore" used to delete the 0xe9 byte; strip() ate the padding.
    assert tried == ["#1234", " pad ", "caé"]
