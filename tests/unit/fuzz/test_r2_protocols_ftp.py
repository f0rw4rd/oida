"""Round-2 regression tests for the FTP fuzzer."""

from unittest.mock import patch

import pytest

from oida.fuzz.core.base_fuzzer import BaseFuzzer
from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.ftp import FTPFuzzer


def _fuzzer(tmp_path, **opts):
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=21,
        session_filename=str(tmp_path / "s"),
        enumerate=False,
        web_interface=False,
        log_session=False,
        protocol_options=opts,
    )
    return FTPFuzzer(config=cfg)


def _callbacks(f):
    def fake_fuzz_all(self):
        self._pre_fuzz_hook()

    with patch.object(BaseFuzzer, "fuzz_all", fake_fuzz_all):
        f.fuzz_all()
    return [c.__name__ for c in f.session._callback_monitor.on_pre_send]


def test_ftps_does_not_install_second_login_callback(tmp_path):
    f = _fuzzer(tmp_path, use_tls=True)
    names = _callbacks(f)
    assert "ftps_auth_pre_send" in names
    assert "state_aware_pre_send" not in names


def test_plain_ftp_keeps_state_aware_callback(tmp_path):
    f = _fuzzer(tmp_path)
    names = _callbacks(f)
    assert "state_aware_pre_send" in names


def _ftps_cb(f):
    from unittest.mock import MagicMock

    f.use_auth = True
    f.state_machine = MagicMock()
    _callbacks(f)
    f._auth_failed = True
    return next(
        c for c in f.session._callback_monitor.on_pre_send if c.__name__ == "ftps_auth_pre_send"
    )


def test_failed_ftps_auth_shuts_socket_instead_of_raising(tmp_path):
    """boofuzz swallows pre_send exceptions; the callback must break the socket."""
    import socket
    from unittest.mock import MagicMock

    cb = _ftps_cb(_fuzzer(tmp_path, use_tls=True))
    a, b = socket.socketpair()
    try:
        target = MagicMock()
        target._target_connection._sock = a
        cb(target, None, None, None)  # must not raise
        with pytest.raises(OSError) as ei:
            a.send(b"PAYLOAD")
        assert ei.value.errno == 32  # EPIPE
    finally:
        a.close()
        b.close()


def test_failed_ftps_auth_without_socket_still_raises(tmp_path):
    from unittest.mock import MagicMock

    cb = _ftps_cb(_fuzzer(tmp_path, use_tls=True))
    target = MagicMock()
    target._target_connection._sock = None
    with pytest.raises(ConnectionError):
        cb(target, None, None, None)


@pytest.mark.parametrize("tls", [False, True])
def test_monitor_stays_plaintext_regardless_of_tls_flag(tmp_path, tls):
    """FTPCommandMonitor.use_ssl is *implicit* TLS, but this fuzzer only does
    *explicit* FTPS (AUTH TLS), whose control channel opens in plaintext. The
    monitor must stay plaintext so it never attempts an implicit-TLS handshake
    an explicit-FTPS/plaintext target would reject (false "target down")."""
    f = _fuzzer(tmp_path)
    f.config.tls_enabled = tls
    (mon,) = f.setup_custom_monitors()
    assert mon.use_ssl is False
