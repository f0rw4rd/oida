"""Connect-failure contract tests (GH issue #59).

One condition (nothing listening on target:port) must produce the same
console line and the same JSON ``error`` vocabulary across protocols:

- ``classify_connection_failure()`` maps OSError errno / library message
  strings to refused / timeout / unreachable / tls / auth / unknown.
- ``connection.record_connect_failure()`` stamps success=False and an
  ``error`` starting with ``connect <cause>`` on every call.
"""

from __future__ import annotations

import errno
import socket
import unittest
from unittest.mock import Mock, patch

from oida.utils.protocol_helpers import classify_connection_failure


class TestClassifyConnectionFailure(unittest.TestCase):
    def test_errno_refused(self):
        e = ConnectionRefusedError("Connect call failed")
        e.errno = errno.ECONNREFUSED
        self.assertEqual(classify_connection_failure(e), "refused")

    def test_errno_timeout(self):
        e = OSError("timed out")
        e.errno = errno.ETIMEDOUT
        self.assertEqual(classify_connection_failure(e), "timeout")

    def test_errno_unreachable(self):
        e = OSError("no route to host")
        e.errno = errno.EHOSTUNREACH
        self.assertEqual(classify_connection_failure(e), "unreachable")

    def test_errno_net_unreachable(self):
        e = OSError("net is down")
        e.errno = errno.ENETUNREACH
        self.assertEqual(classify_connection_failure(e), "unreachable")

    def test_message_refused(self):
        self.assertEqual(
            classify_connection_failure(message="[Errno 111] Connection refused"), "refused"
        )

    def test_message_timeout(self):
        self.assertEqual(
            classify_connection_failure(message="Failed to connect within 2s (timeout)"),
            "timeout",
        )

    def test_message_unreachable(self):
        self.assertEqual(classify_connection_failure(message="host unreachable"), "unreachable")

    def test_message_tls(self):
        self.assertEqual(
            classify_connection_failure(message="SSL handshake certificate verify failed"),
            "tls",
        )

    def test_message_auth(self):
        # "rejected" must match only pyiec61850's connection-rejected
        # phrase, not the bare word - this message is an auth rejection.
        self.assertEqual(
            classify_connection_failure(message="server rejected: access denied"), "auth"
        )

    def test_rejected_message_elapsed_nearly_budget_is_timeout(self):
        """pyiec61850 collapses refused and blackhole-timeout into the same
        "connection-rejected" message; elapsed-vs-budget is the only
        discriminator (a real reject lands in milliseconds, a blackhole
        consumes the whole budget)."""
        self.assertEqual(
            classify_connection_failure(
                message="Failed to connect to 10.255.255.1:102: connection-rejected",
                elapsed=9.8,
                timeout_budget=10.0,
            ),
            "timeout",
        )

    def test_rejected_message_elapsed_under_budget_is_refused(self):
        self.assertEqual(
            classify_connection_failure(
                message="Failed to connect to 127.0.0.1:102: connection-rejected",
                elapsed=0.4,
                timeout_budget=10.0,
            ),
            "refused",
        )

    def test_rejected_message_without_elapsed_stays_refused(self):
        """No timing info: keep the message's word (a library that reports
        connection-rejected has usually hit an active refusal)."""
        self.assertEqual(
            classify_connection_failure(
                message="Failed to connect to 127.00.0.1:102: connection-rejected"
            ),
            "refused",
        )

    def test_unknown_for_bare_text(self):
        self.assertEqual(classify_connection_failure(message="some other error"), "unknown")

    def test_pysoem_open_failure_is_unreachable(self):
        """pysoem raises errno-less 'could not open interface X' for a
        nonexistent/down/busy interface; it must classify as unreachable."""
        self.assertEqual(
            classify_connection_failure(ConnectionError("could not open interface doesnotexist0")),
            "unreachable",
        )

    def test_none_exception_and_message_is_unknown(self):
        self.assertEqual(classify_connection_failure(), "unknown")

    def test_real_connection_refused_errno(self):
        """Ground truth: a refused connect on loopback carries ECONNREFUSED."""
        try:
            with socket.create_connection(("127.0.0.1", 59999), timeout=1):
                self.skipTest("something is listening on 59999; cannot test refusal")
        except OSError as e:
            self.assertEqual(classify_connection_failure(e), "refused")


class TestValidateCaptureInterface(unittest.TestCase):
    """The shared layer-2 interface validator (GH #73)."""

    def test_loopback_exists(self):
        """Ground truth: 'lo' exists on every Linux; the kernel answers."""
        from oida.utils.interface_check import validate_capture_interface

        ok, msg = validate_capture_interface("lo")
        self.assertTrue(ok)
        self.assertEqual(msg, "")

    def test_nonexistent_interface_message_lists_available(self):
        from oida.utils.interface_check import validate_capture_interface

        ok, msg = validate_capture_interface("zz-no-such-if")
        self.assertFalse(ok)
        # psutil is installed under the dev extra, so the Available list
        # renders; the kernel verdict never depends on it.
        self.assertIn("not found", msg)
        if "Available:" in msg:
            self.assertIn("lo", msg)  # loopback is in every list

    def test_empty_name(self):
        from oida.utils.interface_check import validate_capture_interface

        ok, msg = validate_capture_interface("")
        self.assertFalse(ok)
        self.assertIn("no interface given", msg)


class TestLayer2Interface(unittest.TestCase):
    """Every layer-2 runner reports the same canonical failure for a
    nonexistent interface (GH #73): one line, cause `interface`,
    success=False, error ``connect interface ...``, and NO TCP probe -
    a hostname probe is meaningless against an interface name."""

    def _assert_interface_failure(self, obj, cap_patch_target):
        with (
            patch(cap_patch_target, return_value=(True, "")),
            patch("oida.utils.protocol_helpers.probe_connect_failure_cause") as probe,
        ):
            obj.proto_flow()

        probe.assert_not_called()
        self.assertFalse(obj.results["success"])
        self.assertTrue(
            obj.results["error"].startswith("connect interface"),
            f"error was {obj.results['error']!r}",
        )
        self.assertIn("not found", obj.results["error"])
        self.assertEqual(obj.logger.fail.call_count, 1)
        return obj

    def test_ethercat_nonexistent_interface(self):
        from oida.protocols.ethercat.cli_runner import ethercat as EtherCATClass

        obj = EtherCATClass.__new__(EtherCATClass)
        obj.protocol_name = "ETHERCAT"
        obj.default_port = None
        obj.conn = None
        obj.host = obj.ip = "zz-no-such-if"
        obj.interface = "zz-no-such-if"
        obj.logger = Mock()
        obj.results = {"data": {}, "success": None, "port": None}
        obj.args = Mock()
        obj.args.timeout = 2
        obj.args.scan_range = None  # operator did not pass --scan-range
        self._assert_interface_failure(obj, "oida.utils.permissions.check_raw_socket_capability")

    def test_goose_nonexistent_interface(self):
        from oida.protocols.goose.cli_runner import goose as GooseClass

        obj = GooseClass.__new__(GooseClass)
        obj.protocol_name = "GOOSE"
        obj.default_port = None
        obj.conn = None
        obj.host = obj.ip = "zz-no-such-if"
        obj.interface = "zz-no-such-if"
        obj.logger = Mock()
        obj.results = {"data": {}, "success": None, "port": None}
        obj.args = Mock()
        obj.args.timeout = 2
        obj.args.mms_enum = None
        obj.args.rgoose = False
        obj.args.gocb_ref = "LD/LLN0$GO$gcb01"
        self._assert_interface_failure(
            obj, "oida.protocols.goose.cli_runner.check_raw_socket_capability"
        )

    def test_profinet_nonexistent_interface(self):
        from oida.protocols.profinet import profinet as ProfinetClass

        obj = ProfinetClass.__new__(ProfinetClass)
        obj.protocol_name = "PROFINET"
        obj.default_port = None
        obj.conn = None
        obj.host = obj.ip = "zz-no-such-if"
        obj.interface = "zz-no-such-if"
        obj.logger = Mock()
        obj.results = {"data": {}, "success": None, "port": None}
        obj.args = Mock()
        obj.args.timeout = 2
        obj.rpc_only = False
        obj._profinet_response_seen = False
        obj._scan_error = None
        self._assert_interface_failure(obj, "oida.protocols.profinet.check_raw_socket_capability")
        # The response gate must not paper over the connect failure with
        # its own error.
        self.assertTrue(obj.results["error"].startswith("connect interface"))


class TestRecordConnectFailure(unittest.TestCase):
    def _conn(self):
        """Bare concrete connection with just the attributes the method uses."""
        from oida.connection import connection

        class _Concrete(connection):
            proto_flow = None
            create_conn_obj = None
            enum_host_info = None

        obj = _Concrete.__new__(_Concrete)
        obj.logger = Mock()
        obj.results = {"success": None, "data": {}, "port": 502}
        obj.host = "127.0.0.1"
        obj.ip = "127.0.0.1"
        obj.args = Mock(timeout=1)
        return obj

    def test_stamps_success_and_error(self):
        obj = self._conn()
        obj.record_connect_failure("refused")
        self.assertFalse(obj.results["success"])
        self.assertEqual(obj.results["error"], "connect refused")
        obj.logger.fail.assert_called_once_with("Connect failed: refused (127.0.0.1:502)")

    def test_exc_message_folded_in(self):
        obj = self._conn()
        exc = ConnectionRefusedError("[Errno 111] Connect call failed")
        obj.record_connect_failure("refused", exc=exc)
        self.assertIn("Connect call failed", obj.results["error"])
        self.assertTrue(obj.results["error"].startswith("connect refused"))

    def test_detail_appended(self):
        obj = self._conn()
        obj.record_connect_failure("timeout", detail="TLS")
        self.assertEqual(obj.results["error"], "connect timeout (TLS)")

    def test_exc_matching_cause_not_duplicated(self):
        """exc=str 'refused' equals the cause; error stays 'connect refused'."""
        obj = self._conn()
        obj.record_connect_failure("refused", exc=ValueError("refused"))
        self.assertEqual(obj.results["error"], "connect refused")

    def test_unknown_on_port_zero_is_not_probed(self):
        """Port 0 (layer-2 / portless) must never reach the TCP rescue
        probe: Linux refuses a connect to port 0, which used to turn a
        layer-2 failure into a bogus "refused" (CODE_REVIEW C2)."""
        for port in (0, None):
            obj = self._conn()
            obj.results["port"] = port
            obj.default_port = 0
            with patch(
                "oida.utils.protocol_helpers.probe_connect_failure_cause",
                return_value="refused",
            ) as probe:
                obj.record_connect_failure("unknown")
            probe.assert_not_called()
            self.assertEqual(obj.results["error"], "connect unknown")
            obj.logger.fail.assert_called_once_with("Connect failed: unknown (127.0.0.1)")

    def test_unknown_on_serial_transport_is_not_probed(self):
        from oida.connection import SerialConnection

        class _Serial(SerialConnection):
            proto_flow = None
            create_conn_obj = None
            enum_host_info = None

        obj = _Serial.__new__(_Serial)
        obj.logger = Mock()
        obj.results = {"success": None, "data": {}, "port": "/dev/ttyUSB0"}
        obj.host = "/dev/ttyUSB0"
        obj.ip = "/dev/ttyUSB0"
        obj.args = Mock(timeout=1)
        with patch(
            "oida.utils.protocol_helpers.probe_connect_failure_cause",
            return_value="refused",
        ) as probe:
            obj.record_connect_failure("unknown")
        probe.assert_not_called()
        self.assertEqual(obj.results["error"], "connect unknown")

    def test_unknown_on_tcp_port_is_probed(self):
        obj = self._conn()
        with patch(
            "oida.utils.protocol_helpers.probe_connect_failure_cause",
            return_value="refused",
        ) as probe:
            obj.record_connect_failure("unknown")
        probe.assert_called_once_with("127.0.0.1", 502, timeout=1.0)
        self.assertEqual(obj.results["error"], "connect refused")


class TestProtocolConnectFailurePaths(unittest.TestCase):
    """The four protocols named in GH issue #59 must all route their
    connect failures through record_connect_failure(): one failure line,
    success=False, error starting with "connect <cause>".

    The socket probe is patched to "refused" so no test does real network
    I/O against synthetic hosts.
    """

    def _probe_patched(self):
        return patch(
            "oida.utils.protocol_helpers.probe_connect_failure_cause",
            return_value="refused",
        )

    def test_modbus_records_canonical_failure(self):
        """modbus: single failure line (no double print), error set."""
        from oida.protocols.modbus.cli_runner import modbus as ModbusClass

        obj = ModbusClass.__new__(ModbusClass)
        obj.protocol_name = "MODBUS"
        obj.default_port = 502
        obj.conn = None
        obj.args = Mock()
        obj.args.port = 502
        obj.args.timeout = 2
        obj.args.list_maps = False  # Mock attr would be truthy and divert the flow
        obj.args.serial_port = None  # ditto - would divert to the serial branch
        obj.args.udp = False  # ditto - would skip the TCP cause probe
        obj.host = obj.ip = "127.0.0.1"
        obj.logger = Mock()
        obj.results = {"data": {}, "success": None, "port": 502}
        obj.scanner = Mock()
        obj.scanner.connect.return_value = None

        with (
            patch.object(ModbusClass, "_handle_list_maps", return_value=None),
            patch.object(ModbusClass, "_convert_args_to_dict", return_value={}),
            self._probe_patched(),
        ):
            with patch("oida.protocols.modbus.scanner.ModbusScanner") as scanner_cls:
                scanner_cls.return_value = obj.scanner
                obj.proto_flow()

        self.assertFalse(obj.results["success"])
        self.assertTrue(
            obj.results["error"].startswith("connect refused"),
            f"error was {obj.results['error']!r}",
        )
        # Exactly one failure line - the old code printed twice.
        fail_calls = [c for c in obj.logger.fail.call_args_list]
        self.assertEqual(len(fail_calls), 1, f"fail calls: {obj.logger.fail.call_args_list}")

    def test_iec104_records_canonical_failure(self):
        from oida.protocols.iec104.cli_runner import iec104 as IEC104Class

        obj = IEC104Class.__new__(IEC104Class)
        obj.protocol_name = "IEC 104"
        obj.default_port = 2404
        obj.conn = None
        obj.args = Mock()
        obj.args.tls = False
        obj.args.port = 2404
        obj.args.timeout = 2
        obj.host = obj.ip = "127.0.0.1"
        obj.logger = Mock()
        obj.results = {"data": {}, "success": None, "port": 2404}
        obj.scanner = Mock()
        obj.scanner.connect.return_value = None
        obj.scanner.common_address = 1
        obj.scanner.station_scan_error = None  # real scanner always sets this

        with (
            patch.object(IEC104Class, "_convert_args_to_dict", return_value={}),
            patch("oida.protocols.iec104.cli_runner.IEC104Scanner", return_value=obj.scanner),
            self._probe_patched(),
        ):
            obj.proto_flow()

        self.assertFalse(obj.results["success"])
        self.assertEqual(obj.results["error"], "connect refused (TCP)")
        self.assertEqual(obj.logger.fail.call_count, 1)

    def test_dnp3_records_canonical_failure(self):
        from oida.protocols.dnp3.cli_runner import dnp3 as DNP3Class
        from oida.utils.exceptions import ICSConnectionError

        obj = DNP3Class.__new__(DNP3Class)
        obj.protocol_name = "DNP3"
        obj.default_port = 20000
        obj.conn = None
        obj.args = Mock()
        obj.args.port = 20000
        obj.args.timeout = 2
        obj.args.transport = "tcp"
        obj.args.scan_range = None
        obj.host = obj.ip = "127.0.0.1"
        obj.logger = Mock()
        obj.results = {"data": {}, "success": None, "port": 20000}
        obj.scanner = Mock()
        obj.scanner.connect.side_effect = ICSConnectionError(
            "Failed to connect to 127.0.0.1:20000 within 2s", protocol="DNP3"
        )

        with (
            patch("oida.protocols.dnp3.proto_args.validate_args", return_value=None),
            patch.object(DNP3Class, "_build_scanner_args", return_value={}),
            patch("oida.protocols.dnp3.cli_runner.DNP3Scanner", return_value=obj.scanner),
            patch("oida.protocols.dnp3.cli_runner.time.sleep"),
            self._probe_patched(),
        ):
            obj.proto_flow()

        self.assertFalse(obj.results["success"])
        self.assertTrue(
            obj.results["error"].startswith("connect refused"),
            f"error was {obj.results['error']!r}",
        )
        self.assertEqual(obj.logger.fail.call_count, 1)

    def test_opcua_records_canonical_failure(self):
        """opcua: the no-credentials no-anonymous path must set error."""
        from oida.protocols.opcua.cli_runner import opcua as OpcUaClass

        obj = OpcUaClass.__new__(OpcUaClass)
        obj.protocol_name = "OPC UA"
        obj.default_port = 4840
        obj.args = Mock()
        obj.args.port = 4840
        obj.args.timeout = 2
        obj.args.username = None
        obj.args.password = None
        obj.args.certificate = None
        obj.args.privatekey = None
        obj.args.test_rbac = False
        obj.host = obj.ip = "127.0.0.1"
        obj.logger = Mock()
        obj.results = {"data": {}, "success": None, "port": 4840}
        obj._original_url = "opc.tcp://127.0.0.1:4840"
        obj._client = Mock()

        # _pre_auth_discovery path: simulate a refused connect (self + url)
        async def _pre_auth_fail(self_, url):
            obj._connect_failure_cause = "refused"
            obj._connect_failure_exc = ConnectionRefusedError("[Errno 111] Connect call failed")
            return False

        def _parse_creds(value):
            return ([], False) if value is not None else ([], False)

        with (
            patch.object(OpcUaClass, "_pre_auth_discovery", _pre_auth_fail),
            patch.object(OpcUaClass, "_suppress_asyncua_logging", return_value=None),
            patch.object(OpcUaClass, "_restore_asyncua_logging", return_value=None),
            patch("oida.utils.default_credentials.parse_credential_input", _parse_creds),
            patch("oida.protocols.opcua.cli_runner._get_client_class") as gcc,
        ):
            gcc.return_value = Mock()
            # proto_flow runs asyncio.run(_async_proto_flow()); call it
            # directly instead to avoid a real event loop in a unit test.
            import asyncio

            asyncio.run(obj._async_proto_flow())

        self.assertFalse(obj.results["success"])
        self.assertTrue(
            obj.results["error"].startswith("connect refused"),
            f"error was {obj.results['error']!r}",
        )


class TestEtherCATConnectFailure(unittest.TestCase):
    """EtherCAT is layer-2. Nonexistent names are caught by the runner's
    validate_capture_interface() pre-check (TestLayer2Interface); what
    remains here is the residual path - the kernel KNOWS the interface but
    pysoem still cannot open it (down, busy, no link) - which must classify
    from the scanner's stored pysoem exception, never from a TCP probe (the
    probe dials the interface NAME as a hostname and always dead-ends at
    "unknown")."""

    def _base_obj(self):
        from oida.protocols.ethercat.cli_runner import ethercat as EtherCATClass

        obj = EtherCATClass.__new__(EtherCATClass)
        obj.protocol_name = "ETHERCAT"
        obj.default_port = None
        obj.conn = None
        obj.host = obj.ip = "eth0"
        obj.interface = "eth0"
        obj.logger = Mock()
        obj.results = {"data": {}, "success": None, "port": None}
        obj.args = Mock()
        obj.args.timeout = 2
        obj.args.scan_range = None  # operator did not pass --scan-range
        obj.scanner = Mock()
        obj.scanner.connect.return_value = None
        obj.scanner._last_connect_exc = ConnectionError("could not open interface eth0")
        return obj

    def test_open_failure_classifies_unreachable(self):
        """pysoem's errno-less 'could not open interface' maps to
        unreachable; error carries the interface detail."""
        obj = self._base_obj()
        with (
            patch("oida.utils.permissions.check_raw_socket_capability", return_value=(True, "")),
            patch(
                "oida.utils.interface_check.validate_capture_interface",
                return_value=(True, ""),
            ),
            patch.object(type(obj), "_convert_args_to_dict", return_value={}),
            patch("oida.protocols.ethercat.cli_runner.EtherCATScanner", return_value=obj.scanner),
            # The bug this pins: the rescue probe dialed a real TCP connect
            # (interface name as host). Patched away so a regression fails
            # on assertions below, not on network I/O.
            patch("oida.utils.protocol_helpers.probe_connect_failure_cause") as probe,
        ):
            obj.proto_flow()

        probe.assert_not_called()
        self.assertFalse(obj.results["success"])
        self.assertTrue(
            obj.results["error"].startswith("connect unreachable"),
            f"error was {obj.results['error']!r}",
        )
        self.assertIn("could not open interface eth0", obj.results["error"])
        self.assertEqual(obj.logger.fail.call_count, 1)

    def test_open_failure_without_exception_records_unknown_probed(self):
        """connect() None with no stored exception (legacy scanner contract):
        unknown with probed=True - no rescue probe, layer-2 has no socket."""
        obj = self._base_obj()
        obj.scanner._last_connect_exc = None
        with (
            patch("oida.utils.permissions.check_raw_socket_capability", return_value=(True, "")),
            patch(
                "oida.utils.interface_check.validate_capture_interface",
                return_value=(True, ""),
            ),
            patch.object(type(obj), "_convert_args_to_dict", return_value={}),
            patch("oida.protocols.ethercat.cli_runner.EtherCATScanner", return_value=obj.scanner),
            patch("oida.utils.protocol_helpers.probe_connect_failure_cause") as probe,
        ):
            obj.proto_flow()

        probe.assert_not_called()
        self.assertFalse(obj.results["success"])
        self.assertTrue(
            obj.results["error"].startswith("connect unknown"),
            f"error was {obj.results['error']!r}",
        )


if __name__ == "__main__":
    unittest.main()
