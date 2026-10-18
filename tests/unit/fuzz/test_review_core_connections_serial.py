"""Regression tests for the boofuzz-facing contract of SerialConnection."""

from unittest.mock import Mock

from boofuzz.connections import ITargetConnection
from boofuzz.sessions.target import Target

from oida.fuzz.core.connections.serial import SerialConnection


def _conn(read=b""):
    c = SerialConnection("/dev/null")
    c._serial = Mock(is_open=True)
    c._serial.read.return_value = read
    c._serial.write.side_effect = len
    return c


def test_target_recv_passes_max_bytes_keyword():
    c = _conn(b"\x01\x03")
    assert Target(c).recv(max_bytes=64) == b"\x01\x03"
    c._serial.read.assert_called_once_with(64)


def test_target_recv_default_does_not_raise():
    assert Target(_conn()).recv() == b""


def test_target_send_reaches_port():
    c = _conn()
    Target(c).send(b"\x01\x02")
    c._serial.write.assert_called_once_with(b"\x01\x02")


def test_is_itarget_connection():
    assert isinstance(_conn(), ITargetConnection)
