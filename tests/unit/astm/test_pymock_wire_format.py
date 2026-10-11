"""The hand-written ASTM mock (astm-data-server :1396) must frame per E1381.

It ended every non-last record with ETB (a receiver joins them all into one
record), left out the CR before ETX/ETB, wrapped frame numbers 7 -> 1, and
ACKed ENQ in any state, which hid a client that nested a whole session
inside its own transfer. No docker needed: the module is loaded by path.
"""

import importlib.util
from pathlib import Path

import pytest

pytestmark = pytest.mark.core

MOCK = Path(__file__).resolve().parents[3] / "docker/mocks/services/astm/mock/astm_server.py"


@pytest.fixture(scope="module")
def mock():
    spec = importlib.util.spec_from_file_location("oida_astm_pymock", MOCK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Sock:
    def __init__(self):
        self.sent = []

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, n):
        return b"\x06"  # ACK everything the mock sends


def _handler(mock):
    h = mock.ASTMHandler.__new__(mock.ASTMHandler)
    h.request = _Sock()
    h.frame_number = 1
    h.in_transmission = False
    h.current_records = []
    return h


def _frames(sent):
    return [b for b in sent if b.startswith(b"\x02")]


def test_every_record_is_its_own_cr_etx_frame(mock):
    h = _handler(mock)
    h._send_response_message(["H|\\^&|||MOCK", "P|1", "L|1|N"])
    frames = _frames(h.request.sent)
    assert len(frames) == 3
    for f in frames:
        body_end = f.index(b"\x03")
        assert f[body_end - 1 : body_end] == b"\r", f  # CR before ETX
        assert b"\x17" not in f  # no ETB for short records
        body = f[1 : body_end + 1]
        assert f[body_end + 1 : body_end + 3] == f"{sum(body) % 256:02X}".encode()


def test_frame_numbers_wrap_7_to_0(mock):
    h = _handler(mock)
    h._send_response_message([f"R|{i}" for i in range(1, 10)])
    numbers = [int(f[1:2]) for f in _frames(h.request.sent)]
    assert numbers == [1, 2, 3, 4, 5, 6, 7, 0, 1]


def test_enq_during_open_transfer_is_refused(mock):
    h = _handler(mock)
    h._handle_enq()
    assert h.request.sent[-1] == b"\x06"  # first ENQ: ACK
    h._handle_enq()
    assert h.request.sent[-1] == b"\x15"  # nested ENQ: NAK
