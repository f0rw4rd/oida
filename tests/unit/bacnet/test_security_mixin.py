"""
Unit tests for BACnet SecurityMixin.
"""

import unittest
from unittest.mock import Mock

from oida.protocols.bacnet import bacnet
from tests.unit.bacnet.conftest import create_mock_args, create_mock_logger


def _create_instance(**kwargs):
    """Create bacnet instance bypassing __init__."""
    instance = object.__new__(bacnet)
    instance.args = create_mock_args(**kwargs)
    instance.logger = create_mock_logger()
    instance.results = {"data": {}}
    instance.host = "192.168.1.100"
    instance.devices = {
        1001: {"device_id": 1001, "address": "192.168.1.100"},
    }
    instance.objects = {
        1001: {
            "analogValue": [1, 2],
            "binaryValue": [1],
            "analogOutput": [1],
            "binaryOutput": [1],
            "analogInput": [1, 2, 3],
        },
    }
    instance.bacnet = Mock()
    return instance


class TestSecurityAssessment(unittest.TestCase):
    """Test _handle_security_assessment."""

    def test_assessment_reports_anonymous_access(self):
        # --assess now requires --confirm.
        scanner = _create_instance(confirm=True)
        scanner.bacnet.read = Mock(return_value=42)
        scanner.bacnet.write = Mock(return_value=True)
        scanner._handle_security_assessment()
        scanner.logger.display.assert_called()
        scanner.logger.security_finding.assert_called()

    def test_assessment_with_no_devices(self):
        scanner = _create_instance(confirm=True)
        scanner.devices = {}
        scanner._handle_security_assessment()
        scanner.logger.display.assert_called()

    def test_assessment_refuses_without_confirm(self):
        """Verify the --confirm gate on the security assessment."""
        scanner = _create_instance(confirm=False)
        scanner._handle_security_assessment()
        scanner.logger.fail.assert_called()


class TestTestWrite(unittest.TestCase):
    """Test _handle_test_write."""

    def test_write_test_no_objects(self):
        scanner = _create_instance()
        scanner.objects = {}
        scanner._handle_test_write()
        # Should return early without error

    def test_write_test_finds_writable(self):
        # --test-write now requires --confirm.
        scanner = _create_instance(confirm=True)
        scanner.bacnet.read = Mock(return_value=42.0)
        scanner.bacnet.write = Mock(return_value=True)
        scanner._handle_test_write()
        scanner.logger.security_finding.assert_called()

    def test_write_test_no_writable(self):
        scanner = _create_instance(confirm=True)
        scanner.bacnet.read = Mock(return_value=None)
        scanner._handle_test_write()
        scanner.logger.display.assert_called()

    def test_write_test_refuses_without_confirm(self):
        scanner = _create_instance(confirm=False)
        scanner.bacnet.read = Mock(return_value=42.0)
        scanner._handle_test_write()
        scanner.logger.fail.assert_called()


class TestEnumerateWritable(unittest.TestCase):
    """Test _handle_enumerate_writable."""

    def test_enumerate_writable_no_objects(self):
        scanner = _create_instance()
        scanner.objects = {}
        scanner._handle_enumerate_writable()

    def test_enumerate_writable_finds_some(self):
        # --enumerate-writable now requires --confirm.
        scanner = _create_instance(confirm=True)
        scanner.bacnet.read = Mock(return_value=42.0)
        scanner.bacnet.write = Mock(return_value=True)
        scanner._handle_enumerate_writable()
        scanner.logger.security_finding.assert_called()

    def test_enumerate_writable_refuses_without_confirm(self):
        scanner = _create_instance(confirm=False)
        scanner._handle_enumerate_writable()
        scanner.logger.fail.assert_called()


class TestCheckOOS(unittest.TestCase):
    """Test _handle_check_oos."""

    def test_check_oos_no_objects(self):
        scanner = _create_instance()
        scanner.objects = {}
        scanner._handle_check_oos()

    def test_check_oos_readable(self):
        scanner = _create_instance()
        scanner.bacnet.read = Mock(return_value=False)
        scanner._handle_check_oos()
        scanner.logger.warning.assert_called()


class TestCheckReinit(unittest.TestCase):
    """Test _handle_check_reinit."""

    def test_check_reinit_displays_message(self):
        scanner = _create_instance()
        scanner._handle_check_reinit()
        scanner.logger.display.assert_called()


class TestGetPasswordList(unittest.TestCase):
    """Test _get_password_list."""

    def test_default_passwords(self):
        scanner = _create_instance()
        passwords = scanner._get_password_list()
        self.assertIsInstance(passwords, list)
        self.assertIn("", passwords)  # Empty password
        self.assertIn("admin", passwords)
        self.assertIn("bacnet", passwords)
        self.assertTrue(len(passwords) > 20)

    def test_stack_default_inside_test_dcc_quick_check(self):
        # --test-dcc only tries the first 10; the bacnet-stack default DCC
        # password must be among them or the quick check never hits it.
        scanner = _create_instance()
        self.assertIn("filister", scanner._get_password_list()[:10])

    def test_single_password(self):
        scanner = _create_instance(password="secret123")
        passwords = scanner._get_password_list()
        self.assertEqual(passwords, ["secret123"])

    def test_explicit_password_over_20_chars_is_not_sent_and_warns(self):
        # ASHRAE 135: password CharacterString (SIZE(1..20))
        scanner = _create_instance(password="x" * 21)
        self.assertEqual(scanner._get_password_list(), [])
        scanner.logger.warning.assert_called()
        self.assertIn("NOT sent", str(scanner.logger.warning.call_args_list))

    def test_password_of_exactly_20_chars_is_kept(self):
        self.assertEqual(_create_instance(password="y" * 20)._get_password_list(), ["y" * 20])

    def test_wordlist_entries_over_20_chars_are_skipped(self):
        import tempfile
        import os

        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
            tf.write("ok\n" + "z" * 21 + "\nalso\n")
            path = tf.name
        try:
            passwords = _create_instance(password_list=path)._get_password_list()
        finally:
            os.unlink(path)
        self.assertEqual(passwords, ["ok", "also"])

    def test_password_file_missing(self):
        scanner = _create_instance(password_list="/nonexistent/file.txt")
        passwords = scanner._get_password_list()
        # Falls back to default list
        self.assertTrue(len(passwords) > 20)

    def test_password_file_survives_non_utf8_line(self):
        # A text-mode read raised on the latin-1 byte and fell back to the
        # built-in defaults, silently dropping every listed password.
        import tempfile
        import os

        with tempfile.NamedTemporaryFile("wb", suffix=".txt", delete=False) as tf:
            tf.write(b"first\ncaf\xe9\nlast\n")
            path = tf.name
        try:
            passwords = _create_instance(password_list=path)._get_password_list()
        finally:
            os.unlink(path)
        self.assertEqual(passwords, ["first", "caf\xe9", "last"])

    def test_password_file_label_is_basename_only(self):
        """GH #82: wordlist source labels must not print full paths."""
        import tempfile
        import os

        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
            tf.write("pass1\npass2\n")
            path = tf.name
        try:
            scanner = _create_instance(password_list=path)
            passwords = scanner._get_password_list()
        finally:
            os.unlink(path)

        self.assertEqual(passwords, ["pass1", "pass2"])
        msg = " ".join(str(c) for c in scanner.logger.display.call_args_list)
        self.assertIn(os.path.basename(path), msg)
        self.assertNotIn(os.path.dirname(path), msg)


class TestHiddenPathCaps(unittest.TestCase):
    """GH #82: --test-dcc/--test-reinit-pass caps must be announced, not silent."""

    def _host_with_passwords(self, n):
        import tempfile
        import os

        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
            tf.write("\n".join(f"pw{i}" for i in range(n)))
            path = tf.name
        scanner = _create_instance(password_list=path)
        # Pre-load the list now; the file can go away afterwards.
        scanner._loaded_passwords = scanner._get_password_list()
        os.unlink(path)
        scanner._get_password_list = Mock(return_value=scanner._loaded_passwords)
        return scanner

    def test_test_dcc_announces_cap(self):
        scanner = self._host_with_passwords(20)
        # Drive _bacpypes3_test_dcc far enough to hit the cap notice, with
        # every outbound request stubbed to raise so no real I/O happens.
        import asyncio

        async def _run():
            scanner._build_dcc_request = Mock(return_value=Mock())
            scanner._load_dcc_types = Mock(return_value={})

            class _App:
                async def request(self, req):
                    raise RuntimeError("stop")

            await scanner._bacpypes3_test_dcc(_App(), ("192.168.1.100", 47808), 1001, 1.0)

        asyncio.run(_run())
        msgs = " ".join(str(c) for c in scanner.logger.warning.call_args_list)
        self.assertIn("first 10 of 20", msgs)
        self.assertIn("--test-dcc caps at 10", msgs)

    def test_test_reinit_announces_cap(self):
        scanner = self._host_with_passwords(20)

        import asyncio
        from unittest.mock import patch

        class _Dummy:
            def __init__(self, *a, **k):
                pass

        async def _run():
            scanner._load_dcc_types = Mock(return_value={"ErrorRejectAbortNack": RuntimeError})
            types = {
                "ReinitializeDeviceRequest": _Dummy,
                "ReinitializeDeviceRequestReinitializedStateOfDevice": _Dummy,
                "CharacterString": _Dummy,
            }
            with patch("oida.protocols.bacnet.mixins.security._load_bacpypes3", return_value=types):
                await scanner._bacpypes3_test_reinit(_App(), ("192.168.1.100", 47808), 1001, 1.0)

        class _App:
            async def request(self, req):
                raise RuntimeError("stop")

        asyncio.run(_run())
        msgs = " ".join(str(c) for c in scanner.logger.warning.call_args_list)
        self.assertIn("first 5 of 20", msgs)
        self.assertIn("--test-reinit-pass caps at 5", msgs)

    def test_short_list_no_cap_notice(self):
        scanner = self._host_with_passwords(3)

        import asyncio

        async def _run():
            scanner._build_dcc_request = Mock(return_value=Mock())
            scanner._load_dcc_types = Mock(return_value={})

            class _App:
                async def request(self, req):
                    raise RuntimeError("stop")

            await scanner._bacpypes3_test_dcc(_App(), ("192.168.1.100", 47808), 1001, 1.0)

        asyncio.run(_run())
        msgs = " ".join(str(c) for c in scanner.logger.warning.call_args_list)
        self.assertNotIn("caps at", msgs)


if __name__ == "__main__":
    unittest.main()
