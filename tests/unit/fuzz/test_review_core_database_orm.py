"""Regression tests for review findings in fuzz/core/database/orm.py."""

from oida.fuzz.core.database.orm import SQLAlchemyDatabase
from oida.fuzz.core.database.interface import TestCase


def test_reopen_keeps_store_all_payloads(tmp_path):
    p = str(tmp_path / "s.db")
    a = SQLAlchemyDatabase(p)
    a.init_schema(store_all_payloads=True)
    a.store_test_case(TestCase(1, "n", "t", "pass", 5))
    a.store_payload(1, b"abc")
    created = a.get_metadata("created_at")

    b = SQLAlchemyDatabase(p)
    b.init_schema()
    assert b.get_payload(1)["request"] == b"abc"
    assert b.get_metadata("store_all_payloads") == "True"
    assert b.get_metadata("created_at") == created


def test_store_test_case_keeps_crash_fields(tmp_path):
    db = SQLAlchemyDatabase(str(tmp_path / "s.db"))
    db.init_schema()
    db.store_test_cases_bulk(
        [TestCase(2, "n", "t", "crash", 7, "1.1.1.1", 80, "modbus", 3.0, "dead")]
    )
    db.store_test_case(TestCase(2, "n", "t", "crash", 0))
    tc = db.get_test_case(2)
    assert tc.crc32 == 7
    assert tc.protocol == "modbus"
    assert tc.duration_ms == 3.0
    assert tc.monitor_status == "dead"


def test_store_test_case_does_not_downgrade_crash(tmp_path):
    db = SQLAlchemyDatabase(str(tmp_path / "s.db"))
    db.init_schema()
    db.store_test_case(TestCase(3, "n", "t", "crash", 7, "1.1.1.1", 80, "modbus", 3.0, "dead"))
    db.store_test_case(TestCase(3, "n", "t", "pass", 7, "1.1.1.1", 80, "modbus", 1.0, None))
    tc = db.get_test_case(3)
    assert tc.result == "crash"
    assert tc.monitor_status == "dead"
