"""A stray byte before STX must be skipped, not drop the whole frame (C11)."""

from unittest.mock import MagicMock

import pytest

from oida.protocols.astm.mixins import FramingMixin
from oida.protocols.astm.records import ASTMRecordBuilder, CR, ETX, LF, STX, EOT

pytestmark = pytest.mark.core


class _Scanner(FramingMixin):
    pass


class _Sock:
    def __init__(self, data):
        self.d = data
        self.sent = b""

    def recv(self, n):
        if not self.d:
            raise TimeoutError()
        chunk, self.d = self.d[:1024], self.d[1024:]
        return chunk

    def sendall(self, b):
        self.sent += b

    def settimeout(self, t):
        pass


def _make(data):
    s = _Scanner()
    s.conn = _Sock(data)
    s.logger = MagicMock()
    s.record_builder = ASTMRecordBuilder()
    return s


def _frame(s):
    body = b"1" + b"H|\\^&|||ANALYZER^V^1" + CR + ETX
    return STX + body + s._calculate_checksum(body) + CR + LF


def test_clean_frame_parses():
    s = _make(b"")
    frame = _frame(s)
    s.conn = _Sock(frame + EOT)
    assert len(s._read_frames_until_eot()) == 1


def test_leading_stray_byte_is_skipped():
    s = _make(b"")
    frame = _frame(s)
    s.conn = _Sock(b"\x00" + frame + EOT)
    assert len(s._read_frames_until_eot()) == 1
