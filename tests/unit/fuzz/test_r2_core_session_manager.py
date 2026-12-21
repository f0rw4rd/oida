"""Round-2 regression tests for core/session/manager.py."""

from unittest.mock import MagicMock

from boofuzz import ITargetConnection, Session, Target, exception, s_get, s_initialize, s_string

from oida.fuzz.core.session.manager import TestCaseManager


class _Conn(ITargetConnection):
    def __init__(self):
        self.n = 0

    def open(self):
        pass

    def close(self):
        pass

    def recv(self, max_bytes=65536):
        return b""

    def send(self, data):
        self.n += 1
        if self.n == 5:
            raise exception.BoofuzzTargetConnectionAborted(
                socket_errno=90, socket_errmsg="EMSGSIZE"
            )
        return len(data)

    @property
    def info(self):
        return "fake"


def test_rejected_send_not_recorded_with_previous_payload(tmp_path):
    s_initialize("r")
    s_string("AAAA", name="s", fuzzable=True)
    conn = _Conn()
    sess = Session(
        target=Target(connection=conn),
        db_filename=str(tmp_path / "b.db"),
        web_port=None,
        keep_web_open=False,
        sleep_time=0,
        receive_data_after_fuzz=False,
        fuzz_loggers=[],  # the default text logger hex-dumps every case to stdout
    )
    sess.connect(s_get("r"))
    fz = MagicMock()
    fz.session = sess
    fz.config.options = {}
    m = TestCaseManager(fz, database=MagicMock())
    rec = []
    m.record_test_case = lambda **kw: rec.append((kw["test_id"], kw["payload"]))
    m.register_callbacks()
    sess.fuzz(max_depth=1)
    by_id = dict(rec)
    assert by_id[5] == b""
    assert by_id[4] != b"" and by_id[6] != b""
    assert m._actual_sends == sum(1 for _i, p in rec if p)
