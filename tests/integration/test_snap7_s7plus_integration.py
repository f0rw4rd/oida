"""
Siemens S7CommPlus Engine Integration Tests

Tests the S7CommPlus engine fork (auto-detect probe, --s7pp, --s7-classic)
of the oida s7 scanner against the Docker mock services:
  s7comm-s7commplus      port 10104, profile "locked"
  s7comm-s7commplus-open port 10105, profile "open"
  s7comm-snap7           port 10102, classic S7comm (cross-engine matrix)

Mock Server Data (from docker/mocks/services/s7comm/mock/s7commplus_server.py):
  Protocol: S7CommPlus V1 over TPKT/COTP (TCP/102 -> host 10104/10105)
  Locked profile (10104): CreateObject advertises SessionKey fingerprint
    01:A95850575DF7B3DE (family 01, S7-1200), 20-byte challenge 0x51..0x64,
    PAOM string "1;6ES7 215-1AG40-0XB0 ;V4.2". The SessionKey handshake is
    accepted, then the server drops the post-handshake V3 frames - the
    behavior of a protection-locked real PLC (no full session possible).
  Open profile (10105): plain V1 simple mode, full sessions work.
  Root EXPLORE (empty request payload) additionally carries the zlib XML
    blob of a FW 4.5+ PLC: <?xml ...><Document><ConfigTool><Name>
    OIDA-MOCK-7PP</Name></ConfigTool></Document>
  Data blocks (both profiles):
    DB1 (80 B): b"OIDA-MOCK-S7PP-DB1-" + bytes(0x20..0x5F)
    DB2 (96 B): b"OIDA-MOCK-S7PP-DB2-value\\x00" * 4
    DB3 (128 B): bytes((i * 7) & 0xFF for i in range(128))

Test Classification Summary
---------------------------------------------------------------------------
Category A (strict -- mock supports, assert success + validate data):  13 tests
Category B (conditional -- mock may not support, accept 0 or 1):        3 tests
Category C (error handling -- assert failure + validate error events):  8 tests
Total defined in file:                                                 24 tests
Total collected (including inherited from BaseProtocolIntegrationTest): 34 tests
---------------------------------------------------------------------------

Flag Coverage Matrix (S7+ engine surface of proto_args.py):
  --s7pp                    [A] test_s7pp_forced_on_s7plus_mock
  --s7-classic              [C] test_classic_forced_on_s7plus_mock
  --port                    [A] test_autodetect_identifies_locked_plc
  --info                    [A] test_info_uses_probe_identification
  --enumerate-dbs           [A] test_enumerate_dbs_open_profile
  --read-db                 [A] test_read_db_mock_values
  --dump-db                 [B] test_dump_db_open_profile
  --write-db                [C] test_write_db_requires_confirm,
                              [A] test_write_db_with_confirm
  --cpu-stop                [C] test_cpu_stop_requires_confirm
  -I/--read-inputs          [A] test_read_inputs_outputs
  -Q/--read-outputs         [A] test_read_inputs_outputs
  -M/--read-markers         [A] test_read_markers_open_profile
  --read-counters           [A] test_read_counters_via_rid
  --write-markers           [A] test_write_markers_with_confirm_and_verify,
                              [C] test_write_markers_requires_confirm
  -U/--upload-db            [B] test_upload_db_open_profile
  -n/--null-password        [A] test_null_password_open_profile
  --browse                  [B] test_browse_open_profile
  --explore-xml             [A] test_explore_xml_open_profile
  --read-szl-id (S7+ path)  [C] test_classic_only_action_loudly_fails
  --confirm                 [A] test_write_db_with_confirm
  --output                  (all data-asserting tests; result envelope reads)
  (classic flags re-exercised on the classic mock via the inherited tests
   in test_snap7_integration.py; cross-engine cases:
   [A] test_auto_mode_on_classic_mock_stays_classic,
   [C] test_s7pp_forced_on_classic_mock_fails,
   [C] test_session_ops_on_locked_plc_report_refusal,
   [C] test_s7pp_on_closed_port_fails_cleanly)
"""

import json

import pytest

from tests.integration.base_protocol_test import BaseProtocolIntegrationTest
from tests.integration.conftest import MOCK_HOST

# Mock ports (host side)
LOCKED_PORT = 10104  # s7comm-s7commplus (locked profile)
OPEN_PORT = 10105  # s7comm-s7commplus-open (full sessions)
CLASSIC_PORT = 10102  # s7comm-snap7 (classic S7comm)

# Known mock identification (s7commplus_server.py)
MOCK_KEY_FINGERPRINT = "01:A95850575DF7B3DE"
MOCK_ORDER_CODE = "6ES7 215-1AG40-0XB0"
MOCK_DEVICE_NAME = "CPU 1215C DC/DC/DC"
MOCK_KEY_FAMILY = 1

# Known mock DB data
MOCK_DB1_PREFIX = b"OIDA-MOCK-S7PP-DB1-"
MOCK_DB2_PREFIX = b"OIDA-MOCK-S7PP-DB2-value"

# Known mock controller-area data (served as pseudo-DBs at RID 80-84)
MOCK_AREA_I_PREFIX = b"OIDA-MOCK-INPUTS-"
MOCK_AREA_Q_PREFIX = b"OIDA-MOCK-OUTPUTS-"
MOCK_AREA_M_PREFIX = b"OIDA-MOCK-MARKERS-"

# Known mock root-EXPLORE XML content (zlib blob appended by the mock)
MOCK_EXPLORE_XML_MARKER = "OIDA-MOCK-7PP"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _all_messages(log) -> str:
    """Concatenate all log messages into a single lowercase string for searching."""
    return " ".join(e.get("message", "") for e in log.events).lower()


def _combined_text(result, log=None) -> str:
    """Return lowercase combined output + log messages for broad searches."""
    parts = [result.combined_output.lower()]
    if log is not None:
        parts.append(_all_messages(log))
    return " ".join(parts)


def _last_result(out_dir) -> dict:
    """Return the last result record written to the --output directory."""
    candidates = sorted(out_dir.glob("*.json"))
    assert candidates, "no JSON result file was written to the output directory"
    payload = json.loads(candidates[-1].read_text())
    return payload[-1] if isinstance(payload, list) else payload


# ---------------------------------------------------------------------------
# Test Class
# ---------------------------------------------------------------------------


@pytest.mark.s7comm
class TestSnap7S7PlusIntegration(BaseProtocolIntegrationTest):
    """Integration tests for the S7CommPlus engine of the s7 scanner"""

    @property
    def protocol_name(self) -> str:
        return "s7"

    @property
    def default_port(self) -> int:
        return LOCKED_PORT  # primary S7+ mock (locked profile)

    @pytest.mark.xfail(
        strict=True,
        reason="Bug: s7 --timeout 3 against the 10.255.255.1 blackhole hangs in the slot scan past the 15s harness budget (rc -1); same as test_snap7_integration.",
    )
    def test_timeout_handling(self, cli_runner):
        super().test_timeout_handling(cli_runner)

    def get_target(self, host: str = MOCK_HOST, port: int | None = None) -> str:
        return host

    @pytest.fixture
    def port(self):
        """Override the base fixture: MOCK_PORTS maps "s7" to the classic
        mock, but this class's primary target is the S7+ locked mock."""
        return LOCKED_PORT

    # ========================================================================
    # Category A: auto-detection + identification (locked mock, port 10104)
    # ========================================================================

    def test_autodetect_identifies_locked_plc(
        self, cli_runner, target, port, docker_services, tmp_path
    ):
        """Auto mode (no flags) detects S7+ and reports identification [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        assert result.success, f"Auto-detect scan failed: {result.stderr}"
        text = _combined_text(result, result.scan_log)
        assert "s7commplus" in text, f"Expected S7CommPlus engine marker: {text[:500]}"
        assert "s7+ engine" in text, f"Expected S7+ engine selection message: {text[:500]}"

        last = _last_result(tmp_path)
        assert last["success"] is True
        data = last.get("data") or {}
        assert data.get("s7_engine") == "s7plus", f"engine not stamped s7plus: {data}"
        ident = data.get("s7plus_identification") or {}
        assert ident.get("key_fingerprint") == MOCK_KEY_FINGERPRINT
        assert ident.get("order_code") == MOCK_ORDER_CODE
        assert ident.get("device_name") == MOCK_DEVICE_NAME

    def test_s7pp_forced_on_s7plus_mock(self, cli_runner, target, port, docker_services, tmp_path):
        """--s7pp on an S7+ target behaves like auto: identification, success [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--s7pp",
            format="json",
            output=str(tmp_path),
            expect_json=False,
        )

        assert result.success, f"--s7pp scan failed on S7+ mock: {result.stderr}"
        last = _last_result(tmp_path)
        assert (last.get("data") or {}).get("s7_engine") == "s7plus"

    def test_classic_forced_on_s7plus_mock(self, cli_runner, target, port, docker_services):
        """--s7-classic on an S7+ mock: probe skipped, classic engine runs
        (S7-300-style slot scan); must not claim S7CommPlus support [Category C]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--s7-classic",
            json_log=True,
        )

        text = _combined_text(result, result.scan_log)
        assert result.returncode in [0, 1], f"scan crashed: {result.stderr}"
        assert "s7commplus protocol detected" not in text, (
            f"--s7-classic must skip the S7+ probe: {text[:500]}"
        )

    # ========================================================================
    # Category A: identification detail (--info) on the locked mock
    # ========================================================================

    def test_info_uses_probe_identification(
        self, cli_runner, target, port, docker_services, tmp_path
    ):
        """--info reports probe identification (no session needed on locked PLC) [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--info",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        assert result.success, f"--info failed on locked mock: {result.stderr}"
        text = _combined_text(result, result.scan_log)
        assert "identification" in text, f"expected identification message: {text[:500]}"
        ident = (_last_result(tmp_path).get("data") or {}).get("s7plus_identification") or {}
        assert ident.get("order_code") == MOCK_ORDER_CODE
        assert ident.get("key_family") == MOCK_KEY_FAMILY

    # ========================================================================
    # Category A: session operations (open mock, port 10105)
    # ========================================================================

    def test_enumerate_dbs_open_profile(self, cli_runner, target, port, docker_services, tmp_path):
        """--enumerate-dbs lists the 3 mock DBs on the open profile [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--enumerate-dbs",
            format="json",
            output=str(tmp_path),
            expect_json=False,
        )

        assert result.success, f"--enumerate-dbs failed: {result.stderr}"
        s7plus = (_last_result(tmp_path).get("data") or {}).get("s7plus") or {}
        dbs = s7plus.get("datablocks")
        assert isinstance(dbs, list), f"expected datablocks list: {s7plus}"
        assert len(dbs) >= 3, f"expected >=3 mock DBs, got {len(dbs)}"

    def test_read_db_mock_values(self, cli_runner, target, port, docker_services, tmp_path):
        """--read-db returns the exact mock DB bytes [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--read-db",
            "1:0:20",
            format="json",
            output=str(tmp_path),
            expect_json=False,
        )

        assert result.success, f"--read-db failed: {result.stderr}"
        read = ((_last_result(tmp_path).get("data") or {}).get("s7plus") or {}).get("db_read") or {}
        assert read.get("db") == 1 and read.get("size") == 20
        raw = bytes.fromhex(read.get("data", ""))
        assert raw.startswith(MOCK_DB1_PREFIX), f"DB1 content mismatch: {raw!r}"

    def test_write_db_with_confirm(self, cli_runner, target, port, docker_services, tmp_path):
        """--write-db with --confirm writes and the value is readable back [Category A]

        Writes to DB1 offset 64 (inside the pattern tail, past the constant
        prefix) so other read tests asserting the prefix stay valid.
        """
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--write-db",
            "1:64:DEADBEEF",
            "--confirm",
            format="json",
            output=str(tmp_path),
            expect_json=False,
        )

        assert result.success, f"--write-db --confirm failed: {result.stderr}"
        verify_dir = tmp_path / "verify"
        verify = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--read-db",
            "1:64:4",
            format="json",
            output=str(verify_dir),
            expect_json=False,
        )
        assert verify.success, f"verify read failed: {verify.stderr}"
        read = ((_last_result(verify_dir).get("data") or {}).get("s7plus") or {}).get(
            "db_read"
        ) or {}
        raw = bytes.fromhex(read.get("data", ""))
        assert raw == b"\xde\xad\xbe\xef", f"write did not persist: {raw!r}"

    def test_dump_db_open_profile(self, cli_runner, target, port, docker_services, tmp_path):
        """--dump-db reads the full DB (default 1024 B window) [Category B]

        Mock DB1 is 80 bytes; the read may return fewer bytes than requested
        (server clamps to DB size) - the contract is only success + a
        db_read envelope.
        """
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--dump-db",
            "1",
            format="json",
            output=str(tmp_path),
            expect_json=False,
        )

        assert result.returncode in [0, 1]
        s7plus = (_last_result(tmp_path).get("data") or {}).get("s7plus") or {}
        if s7plus.get("db_read"):
            raw = bytes.fromhex(s7plus["db_read"].get("data", ""))
            assert raw.startswith(MOCK_DB1_PREFIX), f"DB1 content mismatch: {raw[:32]!r}"

    # ========================================================================
    # Category C: confirm gates (open mock - the only one with sessions)
    # ========================================================================

    def test_write_db_requires_confirm(self, cli_runner, target, port, docker_services, tmp_path):
        """--write-db without --confirm is refused, no traffic sent [Category C]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--write-db",
            "1:0:DEADBEEF",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        text = _combined_text(result, result.scan_log)
        assert any(term in text for term in ["confirm", "dangerous", "requires"]), (
            f"Expected --confirm rejection message: {text[:500]}"
        )
        # Nothing was written: offset 0 still holds the mock prefix.
        verify_dir = tmp_path / "verify"
        cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--read-db",
            "1:0:4",
            format="json",
            output=str(verify_dir),
            expect_json=False,
        )
        read = ((_last_result(verify_dir).get("data") or {}).get("s7plus") or {}).get(
            "db_read"
        ) or {}
        raw = bytes.fromhex(read.get("data", ""))
        assert raw == MOCK_DB1_PREFIX[:4], f"refusal wrote anyway: {raw!r}"

    def test_cpu_stop_requires_confirm(self, cli_runner, target, port, docker_services):
        """--cpu-stop without --confirm is refused before any traffic [Category C]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--cpu-stop",
            format="json",
            json_log=True,
        )

        text = _combined_text(result, result.scan_log)
        assert any(term in text for term in ["confirm", "dangerous", "requires"]), (
            f"Expected --confirm rejection message: {text[:500]}"
        )

    def test_classic_only_action_loudly_fails(
        self, cli_runner, target, port, docker_services, tmp_path
    ):
        """A classic-only action (--read-szl-id) under the S7+ engine fails
        loudly with success=False, not silently [Category C]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--read-szl-id",
            "0x0011:0x0000",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        text = _combined_text(result, result.scan_log)
        assert "not supported" in text, f"expected not-supported failure: {text[:500]}"
        last = _last_result(tmp_path)
        assert (last.get("data") or {}).get("s7plus_unsupported") == "read_szl_id"
        assert last["success"] is False

    def test_session_ops_on_locked_plc_report_refusal(
        self, cli_runner, target, port, docker_services, tmp_path
    ):
        """Session ops against the locked mock fail with session_refused data
        and identification is still captured (live locked-PLC behavior) [Category C]"""
        result = cli_runner.run(
            self.protocol_name,
            target,
            "--port",
            str(port),
            "--enumerate-dbs",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        text = _combined_text(result, result.scan_log)
        assert "session refused" in text, f"expected session-refused message: {text[:500]}"
        last = _last_result(tmp_path)
        payload = last.get("data") or {}
        assert payload.get("session_refused"), "session_refused not stamped"
        ident = payload.get("s7plus_identification") or {}
        assert ident.get("key_fingerprint") == MOCK_KEY_FINGERPRINT

    # ========================================================================
    # Category A: memory areas via native RIDs (open mock; the mock serves
    # I/Q/M/C/T as pseudo-DBs at RID 80-84, hidden from EXPLORE)
    # ========================================================================

    def test_read_markers_open_profile(self, cli_runner, target, port, docker_services, tmp_path):
        """-M reads the markers area through the native RID [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "-M",
            "0:32",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        assert result.success, f"-M failed: {result.stderr}"
        area_read = ((_last_result(tmp_path).get("data") or {}).get("s7plus") or {}).get(
            "area_read"
        ) or {}
        assert area_read.get("area") == "M", f"expected M area_read: {area_read}"
        raw = bytes.fromhex(area_read.get("data", ""))
        assert raw.startswith(MOCK_AREA_M_PREFIX), f"markers content mismatch: {raw!r}"

    def test_read_inputs_outputs(self, cli_runner, target, port, docker_services, tmp_path):
        """-I and -Q read their areas with the right prefixes [Category A]"""
        for flag, prefix in (("-I", MOCK_AREA_I_PREFIX), ("-Q", MOCK_AREA_Q_PREFIX)):
            out = tmp_path / flag.lstrip("-")
            result = cli_runner.run(
                self.protocol_name,
                MOCK_HOST,
                "--port",
                str(OPEN_PORT),
                flag,
                "0:32",
                format="json",
                output=str(out),
                json_log=True,
                expect_json=False,
            )
            assert result.success, f"{flag} failed: {result.stderr}"
            area_read = ((_last_result(out).get("data") or {}).get("s7plus") or {}).get(
                "area_read"
            ) or {}
            raw = bytes.fromhex(area_read.get("data", ""))
            assert raw.startswith(prefix), f"{flag} content mismatch: {raw!r}"

    def test_read_counters_via_rid(self, cli_runner, target, port, docker_services, tmp_path):
        """--read-counters routes to counter RID 83 [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--read-counters",
            "0:8",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        assert result.success, f"--read-counters failed: {result.stderr}"
        area_read = ((_last_result(tmp_path).get("data") or {}).get("s7plus") or {}).get(
            "area_read"
        ) or {}
        assert area_read.get("area") == "C"
        raw = bytes.fromhex(area_read.get("data", ""))
        assert raw == bytes((i * 3) & 0xFF for i in range(8)), f"counter data mismatch: {raw!r}"

    def test_write_markers_with_confirm_and_verify(
        self, cli_runner, target, port, docker_services, tmp_path
    ):
        """--write-markers --confirm persists; a follow-up -M reads it back [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--write-markers",
            "100:DEADBEEF",
            "--confirm",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )
        assert result.success, f"--write-markers --confirm failed: {result.stderr}"

        verify_dir = tmp_path / "verify"
        cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "-M",
            "100:4",
            format="json",
            output=str(verify_dir),
            expect_json=False,
        )
        area_read = ((_last_result(verify_dir).get("data") or {}).get("s7plus") or {}).get(
            "area_read"
        ) or {}
        raw = bytes.fromhex(area_read.get("data", ""))
        assert raw == b"\xde\xad\xbe\xef", f"area write did not persist: {raw!r}"

    def test_write_markers_requires_confirm(self, cli_runner, target, port, docker_services):
        """--write-markers without --confirm is refused [Category C]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--write-markers",
            "0:FF",
            format="json",
            json_log=True,
            expect_json=False,
        )

        text = _combined_text(result, result.scan_log)
        assert any(term in text for term in ["confirm", "dangerous", "requires"]), (
            f"Expected --confirm rejection message: {text[:500]}"
        )

    # ========================================================================
    # Category B: block upload (open mock has no block store for GET_VAR_
    # SUBSTREAMED, so a graceful failure is also acceptable)
    # ========================================================================

    def test_upload_db_open_profile(self, cli_runner, target, port, docker_services, tmp_path):
        """-U attempts a DB upload via upload_block; mock may lack block
        support so success or a clean failure both pass [Category B]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "-U",
            "1",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
            timeout=30,
        )

        assert result.returncode in [0, 1], f"scan crashed: {result.stderr}"

    # ========================================================================
    # Category A: DB download (write side, confirm-gated) on the open mock
    # ========================================================================

    def test_download_db_round_trip(self, cli_runner, target, port, docker_services, tmp_path):
        """--download-db --confirm writes a file into a DB and it reads back [Category A]

        read_input_bytes() confines the input path to the CLI process CWD
        (same policy as -O, see test_explore_xml_output_file), so the payload
        file is created under os.getcwd(). DB3 is scratch: the open mock
        registers only DB1-3 and no other test asserts on DB3's bytes.
        """
        import os
        import tempfile
        from pathlib import Path

        payload = b"OIDA-DOWNLOAD-ROUNDTRIP-9"
        fd, src_name = tempfile.mkstemp(prefix="s7pp_dl_", suffix=".bin", dir=os.getcwd())
        os.write(fd, payload)
        os.close(fd)
        try:
            result = cli_runner.run(
                self.protocol_name,
                MOCK_HOST,
                "--port",
                str(OPEN_PORT),
                "--download-db",
                src_name,
                "--db-target",
                "3",
                "--confirm",
                format="json",
                output=str(tmp_path),
                json_log=True,
                expect_json=False,
                timeout=30,
            )
            assert result.success, f"--download-db --confirm failed: {result.stderr}"
            text = _combined_text(result, result.scan_log)
            assert "overwrites the live db" in text, (
                f"expected overwrite warning in output: {text[:500]}"
            )
            last = _last_result(tmp_path)
            s7plus = (last.get("data") or {}).get("s7plus") or {}
            assert s7plus.get("download") == {
                "type": "DB",
                "number": 3,
                "bytes": len(payload),
            }, f"download envelope wrong: {s7plus}"
        finally:
            Path(src_name).unlink(missing_ok=True)

        # Verify persistence with an independent read (fresh connection).
        verify_dir = tmp_path / "verify"
        verify = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--read-db",
            f"3:0:{len(payload)}",
            format="json",
            output=str(verify_dir),
            expect_json=False,
        )
        assert verify.success, f"verify read failed: {verify.stderr}"
        read = ((_last_result(verify_dir).get("data") or {}).get("s7plus") or {}).get(
            "db_read"
        ) or {}
        raw = bytes.fromhex(read.get("data", ""))[: len(payload)]
        assert raw == payload, f"download did not persist: {raw!r}"

    def test_download_db_without_confirm_refused(
        self, cli_runner, target, port, docker_services, tmp_path
    ):
        """--download-db without --confirm refuses without opening a session [Category C]"""
        cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(LOCKED_PORT),
            "--download-db",
            "whatever.bin",
            "--db-target",
            "1",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        last = _last_result(tmp_path)
        assert last.get("success") is False, f"refusal must fail the scan: {last}"
        assert (last.get("data") or {}).get("refused") == "--download-db requires --confirm"

    # ========================================================================
    # Category A: null-password probe (open mock grants sessions with no
    # password; the protection level read is the finding)
    # ========================================================================

    def test_null_password_open_profile(self, cli_runner, target, port, docker_services, tmp_path):
        """-n opens a passwordless session and reports the protection level [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "-n",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        assert result.success, f"-n failed: {result.stderr}"
        last = _last_result(tmp_path)
        s7plus = (last.get("data") or {}).get("s7plus") or {}
        assert "null_password" in s7plus, f"null_password envelope missing: {s7plus}"

    # ========================================================================
    # Category A/B: symbolic access (open mock)
    # ========================================================================

    def test_explore_xml_open_profile(self, cli_runner, target, port, docker_services, tmp_path):
        """--explore-xml decompresses the mock's zlib XML metadata [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--explore-xml",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
            timeout=30,
        )

        assert result.success, f"--explore-xml failed: {result.stderr}"
        last = _last_result(tmp_path)
        s7plus = (last.get("data") or {}).get("s7plus") or {}
        envelope = s7plus.get("explore_xml")
        assert envelope, f"explore_xml envelope missing: {s7plus}"
        assert envelope["rid"] == 0 and envelope["chars"] > 0

    def test_explore_xml_output_file(self, cli_runner, target, port, docker_services, tmp_path):
        """--explore-xml -O saves the decompressed XML to disk [Category A]

        safe_file_path() confines -O to the CLI process CWD (same policy as
        test_snap7_integration.py::test_upload_db_writes_output_file), so the
        destination is created under os.getcwd(), not tmp_path.
        """
        import os
        import tempfile
        from pathlib import Path

        fd, out_name = tempfile.mkstemp(prefix="s7pp_xml_", suffix=".xml", dir=os.getcwd())
        os.close(fd)
        out_path = Path(out_name)
        try:
            result = cli_runner.run(
                self.protocol_name,
                MOCK_HOST,
                "--port",
                str(OPEN_PORT),
                "--explore-xml",
                "--output-file",
                str(out_path),
                format="json",
                output=str(tmp_path),
                json_log=True,
                expect_json=False,
                timeout=30,
            )

            assert result.success, f"--explore-xml -O failed: {result.stderr}"
            assert out_path.exists(), f"-O did not write {out_path}"
            content = out_path.read_text()
            assert MOCK_EXPLORE_XML_MARKER in content, f"XML marker missing: {content[:200]}"
        finally:
            out_path.unlink(missing_ok=True)

    def test_browse_open_profile(self, cli_runner, target, port, docker_services, tmp_path):
        """--browse walks the OMS symbol tree; the mock serves no type-info
        container, so an empty tree with success is the expected floor
        (the graceful path — the real PLC path needs LID=1 reads) [Category B]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(OPEN_PORT),
            "--browse",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
            timeout=30,
        )

        assert result.success, f"--browse failed: {result.stderr}"
        last = _last_result(tmp_path)
        s7plus = (last.get("data") or {}).get("s7plus") or {}
        assert "browse" in s7plus, f"browse envelope missing: {s7plus}"
        assert isinstance(s7plus["browse"], list)

    # ========================================================================
    # Category A/C: cross-mock engine matrix (classic mock, port 10102)
    # ========================================================================

    def test_auto_mode_on_classic_mock_stays_classic(
        self, cli_runner, target, port, docker_services, tmp_path
    ):
        """Auto mode on a classic S7comm PLC stays on the classic engine [Category A]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(CLASSIC_PORT),
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        assert result.success, f"classic scan failed: {result.stderr}"
        assert (_last_result(tmp_path).get("data") or {}).get("s7_engine") == "classic"

    def test_s7pp_forced_on_classic_mock_fails(
        self, cli_runner, target, port, docker_services, tmp_path
    ):
        """--s7pp on a classic-only target fails the scan (no fallback) [Category C]"""
        result = cli_runner.run(
            self.protocol_name,
            MOCK_HOST,
            "--port",
            str(CLASSIC_PORT),
            "--s7pp",
            format="json",
            output=str(tmp_path),
            json_log=True,
            expect_json=False,
        )

        text = _combined_text(result, result.scan_log)
        assert "--s7pp forced" in text or "not s7commplus" in text, (
            f"expected forced-S7+ failure message: {text[:500]}"
        )
        last = _last_result(tmp_path)
        assert last["success"] is False, "--s7pp on classic must not report success"

    def test_s7pp_on_closed_port_fails_cleanly(self, cli_runner, tmp_path):
        """--s7pp against a dead port: transport failure -> scan fails [Category C]"""
        result = cli_runner.run(
            self.protocol_name,
            "127.0.0.1",
            "--port",
            "65534",
            "--s7pp",
            "--timeout",
            "3",
            format="json",
            output=str(tmp_path),
            timeout=15,
            expect_json=False,
        )

        last = _last_result(tmp_path)
        assert last["success"] is False, "dead-port --s7pp must fail"
        assert result.returncode != -1, "must not hang"
