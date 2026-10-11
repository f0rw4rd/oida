"""S1F2 identity: the strict mock's SECS-II items and the scanner's decode.

The strict mock (secs-equipment-strict) hand-encodes its replies. It used
to emit a stray 0x00 before every format byte and wrong format codes, and
the scanner never decoded the S1F2 reply at all (secsgem's are_you_there()
returns the raw HSMS message), so MDLN/SOFTREV were never reported. No
docker needed: the mock module is loaded by path and its bytes go through
secsgem's real SECS-II decoder.
"""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

from oida.protocols.secs.scanner import SecsScanner

pytestmark = pytest.mark.core

secsgem_functions = pytest.importorskip("secsgem.secs.functions")

MOCK = (
    Path(__file__).resolve().parents[3] / "docker/mocks/services/secs/mock/secs_equipment_strict.py"
)


@pytest.fixture(scope="module")
def mock():
    spec = importlib.util.spec_from_file_location("oida_secs_strict_mock", MOCK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _handler():
    return SimpleNamespace(
        settings=SimpleNamespace(streams_functions=secsgem_functions.StreamsFunctions())
    )


def _message(stream, function, data):
    return SimpleNamespace(header=SimpleNamespace(stream=stream, function=function), data=data)


class TestStrictMockItems:
    def test_s1f2_is_semi_e5_shaped(self, mock):
        # L,2 <A "STRICTMOCK"> <A "1.0.0">: format byte = code << 2 | 1.
        assert mock._s1f2() == (
            bytes((0x01, 2)) + bytes((0x41, 10)) + b"STRICTMOCK" + bytes((0x41, 5)) + b"1.0.0"
        )

    def test_s1f14_is_semi_e5_shaped(self, mock):
        assert mock._s1f14(True).startswith(bytes((0x01, 2, 0x21, 1, 0x00, 0x01, 2)))

    def test_s1f2_decodes_with_secsgem(self, mock):
        decoded = secsgem_functions.SecsS01F02()
        decoded.decode(mock._s1f2())
        assert decoded.get() == ["STRICTMOCK", "1.0.0"]

    def test_s1f14_decodes_with_secsgem(self, mock):
        decoded = secsgem_functions.SecsS01F14()
        decoded.decode(mock._s1f14(True))
        assert decoded.get()["COMMACK"] == 0
        assert decoded.get()["MDLN"] == ["STRICTMOCK", "1.0.0"]


class TestScannerIdentity:
    def test_mdln_and_softrev_reported(self, mock):
        out = SecsScanner._s1f2_identity(_handler(), _message(1, 2, mock._s1f2()))
        assert out["mdln"] == "STRICTMOCK"
        assert out["softrev"] == "1.0.0"
        assert out["are_you_there"] == ["STRICTMOCK", "1.0.0"]
        assert "identity_error" not in out

    def test_malformed_items_are_an_identity_error(self):
        # The old mock encoding: stray 0x00 before each format byte.
        old = b"\x00\x01\x02" + b"\x00\x40\x0aSTRICTMOCK" + b"\x00\x40\x051.0.0"
        out = SecsScanner._s1f2_identity(_handler(), _message(1, 2, old))
        assert "mdln" not in out
        assert out["identity_error"]

    def test_no_reply_is_an_identity_error(self):
        out = SecsScanner._s1f2_identity(_handler(), None)
        assert out["are_you_there"] is None
        assert "no S1F2 reply" in out["identity_error"]

    def test_host_form_empty_list_has_no_identity(self):
        out = SecsScanner._s1f2_identity(_handler(), _message(1, 2, bytes((0x01, 0))))
        assert "mdln" not in out
        assert out["identity_error"] == "S1F2 reply carried no MDLN/SOFTREV"
