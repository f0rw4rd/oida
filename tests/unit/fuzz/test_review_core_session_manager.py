"""Regression: evicted lightweight-mode pass cases must stay replayable."""

from types import SimpleNamespace

from oida.fuzz.core.database.mock import MockDatabase
from oida.fuzz.core.session.manager import TestCaseManager


class _Log:
    def __init__(self):
        self.lines = []

    def display(self, msg="", *a, **k):
        self.lines.append(str(msg))

    success = warning = fail = debug = display


class _Sock:
    def __init__(self):
        self.sent = []

    def open(self):
        pass

    def send(self, data):
        self.sent.append(data)
        return len(data)

    def close(self):
        pass


def _manager(payload=b"\x01\x02\x03"):
    config = SimpleNamespace(
        session_filename="unused",
        monitor_check_interval=2,
        protocol="modbus",
        seed=None,
        options={},
        target_ip="127.0.0.1",
        target_port=502,
    )
    sock = _Sock()
    fuzzer = SimpleNamespace(config=config, log=_Log(), session=None)
    fuzzer._create_socket = lambda: sock
    fuzzer._regenerate_payload = lambda i: payload
    db = MockDatabase()
    db.init_schema()
    return TestCaseManager(fuzzer, database=db, read_only=True), fuzzer, sock


def test_replay_of_evicted_pass_case_regenerates_and_sends():
    mgr, fuzzer, sock = _manager()
    assert mgr.database.get_test_case(5) is None
    assert mgr.replay_test_case(5) is True
    assert sock.sent == [b"\x01\x02\x03"]


def test_replay_unregenerable_case_still_fails():
    mgr, fuzzer, sock = _manager()

    def boom(i):
        raise ValueError("out of range")

    fuzzer._regenerate_payload = boom
    assert mgr.replay_test_case(99999) is False
    assert sock.sent == []


def test_detail_of_evicted_pass_case_points_at_regeneration():
    mgr, fuzzer, _ = _manager()
    mgr.get_test_case_details(5)
    out = "\n".join(fuzzer.log.lines)
    assert "not found" not in out
    assert "regenerate the payload using index=5" in out


def test_metadata_records_protocol_options_not_empty():
    import json

    from oida.fuzz.core.config import FuzzerConfig

    opts = {"unit_id": 5, "enable_write": True}
    mgr, fuzzer, _ = _manager()
    base = FuzzerConfig(
        protocol="modbus", target_ip="127.0.0.1", target_port=502, protocol_options=opts
    )
    fuzzer.config = base
    mgr.read_only = False
    mgr._store_session_metadata()
    stored = mgr.database.get_all_metadata()["config_options"]
    assert json.loads(stored) == opts
