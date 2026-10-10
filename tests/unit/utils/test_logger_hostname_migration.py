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
2. ``update_logger_host()`` keeps the pre-resolution key as an alias of the
   migrated logger, so a lookup by the raw target string returns the same
   instance instead of constructing a second one. The alias is the exact,
   untruncated target: an earlier version matched the 16-char display
   hostname and merged two targets sharing that prefix into one logger.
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

    def test_hostnames_sharing_a_display_prefix_do_not_alias(self):
        # The display hostname is truncated to 16 chars; both of these
        # truncate to "plc-building-a-0". Matching the alias on it made B's
        # lookup return A's logger, wipe A's findings and later rewrite A's
        # host to B's IP.
        a, b = "plc-building-a-01.example.com", "plc-building-a-02.example.com"
        la = get_logger("Modbus", a, 502)
        update_logger_host("Modbus", a, 502, "10.0.0.1", hostname=a)
        la.security_finding("from A")
        lb = get_logger("Modbus", b, 502)
        self.assertIsNot(lb, la, "B must not alias onto A's logger")
        self.assertEqual(len(la.findings), 1, "B's lookup wiped A's findings")
        update_logger_host("Modbus", b, 502, "10.0.0.2", hostname=b)
        self.assertEqual(la.extra.get("host"), "10.0.0.1", "A's host was rewritten")
        # The scanner-phase lookups still land on each target's own logger.
        self.assertIs(get_logger("Modbus", a, 502), la)
        self.assertIs(get_logger("Modbus", b, 502), lb)

    def test_prefix_sharing_hostnames_on_a_reused_worker_thread(self):
        # Sweeps reuse pool threads, and the display hostname lives in
        # per-thread state: A then B on one worker is the collision shape.
        from concurrent.futures import ThreadPoolExecutor

        targets = [
            ("plc-building-a-01.example.com", "10.0.0.1"),
            ("plc-building-a-02.example.com", "10.0.0.2"),
        ]

        def scan(target):
            name, ip = target
            runner = get_logger("Modbus", name, 502)
            update_logger_host("Modbus", name, 502, ip, hostname=name)
            scanner = get_logger("Modbus", name, 502)
            return runner, scanner, scanner.extra.get("host")

        with ThreadPoolExecutor(max_workers=1) as pool:
            (ra, sa, host_a), (rb, sb, host_b) = list(pool.map(scan, targets))
        self.assertIs(sa, ra)
        self.assertIs(sb, rb)
        self.assertIsNot(ra, rb)
        self.assertEqual((host_a, host_b), ("10.0.0.1", "10.0.0.2"))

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
