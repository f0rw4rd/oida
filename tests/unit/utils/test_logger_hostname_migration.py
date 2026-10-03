"""Regression tests for the hostname-target double-logger split (#69).

Scanning a hostname target used to split logging into two prefix styles:
connection.__init__ resolves the IP and migrates the cache key
``modbus:<hostname>:<port>`` -> ``modbus:<ip>:<port>`` via
update_logger_host(), but ``_convert_args_to_dict()`` then let the raw
Namespace ``rhost`` clobber the resolved IP seeded into the ArgsDict, so the
Layer-1 scanner's ``_init_logger`` looked up the (now migrated-away)
``modbus:<hostname>:<port>`` key, cache-missed, and built a second logger
with the raw hostname and an empty hostname column. One scan, two prefixes.

Two fixes, both pinned here:
1. ``_convert_args_to_dict()`` must not clobber the resolved ``rhost``.
2. ``get_logger()`` aliases a raw-host miss onto the migrated logger for the
   same protocol/port instead of constructing a second instance.
"""

from __future__ import annotations

import unittest
from argparse import Namespace

from oida.utils import ics_logger
from oida.utils.ics_logger import get_logger, update_logger_host


def _cache_snapshot():
    """Copy of the logger cache: {key: logger}."""
    with ics_logger._logger_cache_lock:
        return dict(ics_logger._logger_cache)


class TestGetLoggerMigrationAlias(unittest.TestCase):
    """get_logger must alias a raw-host lookup onto the migrated logger."""

    def setUp(self):
        # Isolate the shared module cache for each test.
        with ics_logger._logger_cache_lock:
            self._saved = dict(ics_logger._logger_cache)
            ics_logger._logger_cache.clear()

    def tearDown(self):
        with ics_logger._logger_cache_lock:
            ics_logger._logger_cache.clear()
            ics_logger._logger_cache.update(self._saved)

    def test_raw_host_lookup_aliases_migrated_logger(self):
        # The connection phase: logger created under the raw host, then
        # migrated to the resolved IP when DNS resolves.
        first = get_logger("Modbus", "plc.example.lan", 502)
        migrated = update_logger_host(
            "Modbus", "plc.example.lan", 502, "10.0.0.5", hostname="plc.example.lan"
        )
        self.assertIs(migrated, first)

        # The scanner phase: lookup with the still-unresolved host must NOT
        # build a second logger - it must return the migrated one.
        second = get_logger("Modbus", "plc.example.lan", 502)
        self.assertIs(second, first)
        self.assertEqual(second.extra.get("host"), "10.0.0.5")

        # And exactly one distinct Modbus logger instance exists for this
        # port (keys may alias, instances must not multiply).
        modbus_keys = [k for k in _cache_snapshot() if k.startswith("modbus:")]
        instances = {id(_cache_snapshot()[k]) for k in modbus_keys}
        self.assertEqual(len(instances), 1, f"cache holds: {modbus_keys}")

    def test_unrelated_host_still_gets_own_logger(self):
        # Guard against over-eager aliasing: a different host with no
        # migration history must still construct a FRESH instance. Counting
        # cache keys would not do - the alias path also inserts a key - so
        # compare identities.
        first = get_logger("Modbus", "10.9.9.9", 502)
        second = get_logger("Modbus", "10.9.9.8", 502)
        self.assertIsNot(first, second, "distinct hosts must not alias to one logger")

    def test_different_port_never_aliases(self):
        # Port is part of the identity; same host on another port is another
        # target and must never alias.
        first = get_logger("Modbus", "plc.example.lan", 502)
        second = get_logger("Modbus", "plc.example.lan", 5020)
        self.assertIsNot(first, second, "a different port must not alias to one logger")


class TestConvertArgsKeepsResolvedHost(unittest.TestCase):
    """_convert_args_to_dict must keep the resolved IP in rhost."""

    @staticmethod
    def _conn(args):
        # Bypass __init__ (it connects): _convert_args_to_dict only reads
        # self.args and self.ip. connection is ABC-abstract, so stub the
        # three abstract methods on the fly.
        from oida.connection import connection as ConnectionBase

        class _Concrete(ConnectionBase):
            def create_conn_obj(self):  # pragma: no cover - never called
                pass

            def enum_host_info(self):  # pragma: no cover - never called
                pass

            def proto_flow(self):  # pragma: no cover - never called
                pass

        conn = _Concrete.__new__(_Concrete)
        conn.args = args
        conn.ip = "10.0.0.5"  # resolved by __init__ before _convert_args_to_dict
        return conn

    def test_namespace_rhost_does_not_clobber_resolved_ip(self):
        # Minimal namespace the way scan_target stamps it: rhost still the
        # unresolved target string; port under the 'port' dest.
        args = Namespace(rhost="plc.example.lan", port=502, timeout=3)
        conn = self._conn(args)

        d = conn._convert_args_to_dict()

        self.assertEqual(d["rhost"], "10.0.0.5", "resolved IP must survive the copy loop")
        self.assertEqual(d["rport"], 502, "port dest must still map to rport")
        self.assertEqual(d["timeout"], 3, "other keys must still copy through")

    def test_hostname_key_still_copies(self):
        # Only rhost is special-cased; an unrelated 'hostname' style key on
        # the namespace must still copy normally.
        args = Namespace(rhost="plc.example.lan", port=502, hostname="alias")
        conn = self._conn(args)

        d = conn._convert_args_to_dict()

        self.assertEqual(d["hostname"], "alias")
        self.assertEqual(d["rhost"], "10.0.0.5")


if __name__ == "__main__":
    unittest.main()
