"""Per-connection sequence reset and reconnect options reaching FTP connections."""

from unittest.mock import MagicMock

from oida.fuzz.core.base_fuzzer import CommonState, RequestInfo
from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.core.connections.base import MockConnectionFactory
from oida.fuzz.core.session.sequence import SequenceConfig
from oida.fuzz.core.session.state_context import StateContext
from oida.fuzz.core.session.state_machine import ProtocolState, StateMachine
from oida.fuzz.core.stateful_fuzzer import StatefulFuzzer
from oida.fuzz.protocols.ftp import FTPConnection, FTPFuzzer, FTPSConnection


class _Auth:
    def authenticate(self, conn):
        return True

    def get_credentials(self):
        return {}


class _Fuzzer(StatefulFuzzer):
    def _define_protocol(self):  # pragma: no cover
        pass


def test_sequences_restart_on_new_connection_only():
    ctx = StateContext()
    mgr = ctx.get_sequence_manager("proto")
    mgr.add_sequence(SequenceConfig(name="packet_id", initial=1))
    connected = ProtocolState("CONNECTED")
    sm = StateMachine(connected, [connected], context=ctx)

    f = object.__new__(_Fuzzer)
    f.log = MagicMock()
    f.PROTOCOL_NAME = "t"
    f.DEFAULT_REQUEST_STATE = CommonState.ANY
    f.state_machine = sm
    f.authenticator = _Auth()
    f._auth_failed = False
    f._auth_callback_registered = False
    f._authenticated_conn_id = None
    f._current_state = CommonState.CONNECTED.value
    f._available_requests = {"R": RequestInfo("R", "", requires_state=CommonState.AUTHENTICATED)}
    f._node_to_request_map = {}

    class Conn:
        _connection_generation = 1

    conn = Conn()
    target = MagicMock()
    target._target_connection = conn
    session = MagicMock()
    session._callback_monitor.on_pre_send = []
    session.targets = [target]
    f._session = session
    f._setup_auth_callback()
    cb = session._callback_monitor.on_pre_send[-1]

    def send():
        session.fuzz_node = MagicMock()
        session.fuzz_node.name = "R"
        cb(target, MagicMock(), session, MagicMock())

    send()
    mgr.get_and_increment("packet_id")
    mgr.get_and_increment("packet_id")
    send()  # same connection: counters belong to it and must keep running
    assert mgr.get("packet_id") == 3
    conn._connection_generation = 2  # reconnect
    send()
    assert mgr.get("packet_id") == 1


def _ftp_fuzzer(tmp_path, **cfg):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=21,
        session_filename=str(tmp_path / "s"),
        enumerate=False,
        **cfg,
    )
    return FTPFuzzer(config=config, connection_factory=MockConnectionFactory())


def test_reconnect_options_reach_ftp_connection(tmp_path):
    conn = _ftp_fuzzer(tmp_path, reconnect_delay=0.25, max_reconnect_attempts=7)._create_socket()
    assert isinstance(conn, FTPConnection)
    assert conn.max_reconnect_attempts == 7
    assert conn.reconnect_delay == 0.25
    assert conn.max_retries == 7
    assert conn.retry_delay == 0.25


def test_reconnect_options_reach_ftps_connection(tmp_path):
    f = _ftp_fuzzer(tmp_path, reconnect_delay=0.1, max_reconnect_attempts=2)
    f.config.protocol_options["use_tls"] = True
    conn = f._create_socket()
    assert isinstance(conn, FTPSConnection)
    assert (conn.max_reconnect_attempts, conn.reconnect_delay) == (2, 0.1)


def test_unset_reconnect_options_keep_defaults(tmp_path):
    conn = _ftp_fuzzer(tmp_path)._create_socket()
    assert (conn.max_reconnect_attempts, conn.reconnect_delay) == (3, 1.0)
