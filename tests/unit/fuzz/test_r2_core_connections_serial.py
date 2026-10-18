"""Round-2 regression tests for oida.fuzz.core.connections.serial."""

import pytest
import serial
from boofuzz import exception as boofuzz_exception

from oida.fuzz.core.connections.serial import SerialConnection


def test_open_failure_maps_to_boofuzz_connect_failed(monkeypatch):
    """open() must raise BoofuzzTargetConnectionFailedError, the only type
    boofuzz's _open_connection_keep_trying retries on."""

    def boom(*a, **k):
        raise serial.SerialException("could not open port")

    monkeypatch.setattr(serial, "Serial", boom)
    conn = SerialConnection("/dev/does-not-exist")
    with pytest.raises(boofuzz_exception.BoofuzzTargetConnectionFailedError):
        conn.open()
    assert conn._serial is None


def test_open_oserror_maps_to_boofuzz_connect_failed(monkeypatch):
    def boom(*a, **k):
        raise OSError(16, "busy")

    monkeypatch.setattr(serial, "Serial", boom)
    with pytest.raises(boofuzz_exception.BoofuzzTargetConnectionFailedError):
        SerialConnection("/dev/ttyUSB0").open()
