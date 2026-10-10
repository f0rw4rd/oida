"""Z2: the default fuzz session database must not be shared across targets.

The session DB keys its test_cases/crashes tables on the integer case id
alone, so two targets written to one DB file overwrite each other's crash
rows. Without an explicit --session, the CLI now derives a per-target name
so each target keeps its own crash history.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock

from oida.fuzz_cli import default_session_name


def test_distinct_targets_get_distinct_session_names():
    a = default_session_name("modbus", "10.0.0.1", 502)
    b = default_session_name("modbus", "10.0.0.2", 502)
    c = default_session_name("modbus", "10.0.0.1", 10502)
    assert len({a, b, c}) == 3


def test_ipv6_literal_is_filesystem_safe():
    name = default_session_name("coap", "fe80::1", 5683)
    assert ":" not in name and "/" not in name
    assert name.endswith("_session")


def _manager(session_filename, ip, proto):
    from oida.fuzz.core.session.manager import TestCaseManager

    cfg = SimpleNamespace(
        session_filename=session_filename,
        monitor_check_interval=10,
        target_ip=ip,
        target_port=502,
        protocol=proto,
        seed=1,
    )
    return TestCaseManager(SimpleNamespace(config=cfg, log=MagicMock(), _session=None))


def test_per_target_default_isolates_crash_rows(tmp_path, monkeypatch):
    """Two targets using the derived default names keep each crash. With the
    pre-fix shared constant they would land in one file and target B's
    case-50 crash would overwrite target A's."""
    # monkeypatch.chdir restores the cwd; a bare os.chdir leaked into later
    # tests on the same xdist worker (relative-path tests like the uv.lock
    # contract then failed).
    monkeypatch.chdir(tmp_path)
    na = default_session_name("modbus", "10.0.0.1", 502)
    nb = default_session_name("modbus", "10.0.0.2", 502)
    assert na != nb

    a = _manager(na, "10.0.0.1", "modbus")
    for i in range(1, 61):
        a.record_test_case(
            i, "req", b"A%d" % i, "crash" if i == 50 else "pass", crash_info="A crashed"
        )
    a.save_session_progress(final=True)

    b = _manager(nb, "10.0.0.2", "modbus")
    for i in range(1, 61):
        b.record_test_case(
            i, "req", b"B%d" % i, "crash" if i == 50 else "pass", crash_info="B crashed"
        )
    b.save_session_progress(final=True)

    assert a.database.get_crash(50).payload == b"A50"
    assert b.database.get_crash(50).payload == b"B50"
