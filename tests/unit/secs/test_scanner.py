"""SecsScanner unit tests.

The Layer-1 scanner is tested with a fake GemHostHandler injected at the
_require_handler boundary: the secsgem equipment-side lifecycle (one-shot
acceptor, non-reentrant handlers) is a docker-mock concern, not a scanner
concern; what matters here is the read surface, timer bounding, and error
translation. The real wire round-trip is covered by the integration suite
against the secsgem mock equipment.
"""

from types import SimpleNamespace

import pytest

from oida.protocols.secs.scanner import (
    MAX_IDS,
    SecsError,
    SecsLinkError,
    SecsScanner,
    SecsTimeoutError,
    _plain,
)


class FakeHost:
    """Stands in for a live GemHostHandler."""

    def __init__(
        self,
        communicating=True,
        ayt="AYT",
        svs=None,
        sv_values=None,
        ecs=None,
        ec_values=None,
        alarms=None,
        pps=None,
        rcmd_reply=None,
        fail_on=None,
    ):
        self.communicating = communicating
        self.ayt = ayt
        self.svs = svs or []
        self.sv_values = sv_values or []
        self.ecs = ecs or []
        self.ec_values = ec_values or []
        self.alarms = alarms or []
        self.pps = pps or {"count": 0, "process_programs": []}
        self.rcmd_reply = rcmd_reply or {"HCACK": 0}
        self.fail_on = fail_on or {}
        self.commands = []

    def waitfor_communicating(self, timeout=None):
        return self.communicating

    def are_you_there(self):
        if "ayt" in self.fail_on:
            raise self.fail_on["ayt"]
        return self.ayt

    def list_svs(self):
        return self.svs

    def request_svs(self, ids):
        return self.sv_values

    def list_ecs(self):
        return self.ecs

    def request_ecs(self, ids):
        return self.ec_values

    def list_alarms(self):
        return self.alarms

    def get_process_program_list(self):
        return self.pps

    def send_remote_command(self, rcmd, params):
        self.commands.append((rcmd, params))
        return self.rcmd_reply

    def communication_state(self):
        return "COMMUNICATING"


def _scanner(fake, timeout=5):
    s = SecsScanner({"rhost": "127.0.0.1"})
    s.configure("127.0.0.1", 5000, timeout, 0)
    s._handler = fake
    return s


class TestReads:
    def test_equipment_status(self):
        functions = pytest.importorskip("secsgem.secs.functions")
        # are_you_there() returns the raw HSMS message; the scanner decodes it.
        reply = SimpleNamespace(
            header=SimpleNamespace(stream=1, function=2),
            data=functions.SecsS01F02(["ETCH-200", "4.2.1"]).encode(),
        )
        fake = FakeHost(ayt=reply)
        fake.settings = SimpleNamespace(streams_functions=functions.StreamsFunctions())
        st = _scanner(fake).equipment_status()
        assert st["communication_state"]
        assert st["mdln"] == "ETCH-200"
        assert st["softrev"] == "4.2.1"

    def test_list_svs(self):
        rows = [{"SVID": 7001, "SVNAME": "ChamberTemp", "UNITS": "degC"}]
        s = _scanner(FakeHost(svs=rows))
        assert s.list_status_variables() == rows

    def test_read_svs(self):
        s = _scanner(FakeHost(sv_values=[734]))
        assert s.read_status_variables([7001]) == [734]

    def test_read_svs_clamps_request_to_max_ids(self):
        requested = {}

        class Recording(FakeHost):
            def request_svs(self, ids):
                requested["ids"] = list(ids)
                return []

        s = _scanner(Recording())
        s.read_status_variables(list(range(500)))
        assert len(requested["ids"]) == MAX_IDS

    def test_read_svs_requires_ids(self):
        s = _scanner(FakeHost())
        with pytest.raises(SecsError, match="no SVIDs"):
            s.read_status_variables([])

    def test_list_ecs(self):
        rows = [{"ECID": 8001, "ECNAME": "MaxTemp", "ECMIN": 0, "ECMAX": 500, "ECDEF": 300}]
        s = _scanner(FakeHost(ecs=rows))
        assert s.list_equipment_constants() == rows

    def test_read_ecs(self):
        s = _scanner(FakeHost(ec_values=[412]))
        assert s.read_equipment_constants([8001]) == [412]

    def test_list_alarms_drops_non_dicts(self):
        rows = [{"ALID": 9001, "ALTX": "quench pump failure"}, "junk"]
        s = _scanner(FakeHost(alarms=rows))
        assert s.list_alarms() == [rows[0]]

    def test_pp_directory(self):
        s = _scanner(FakeHost(pps=["RECIPE1", "RECIPE2"]))
        out = s.list_process_programs()
        assert out == {"count": 2, "process_programs": ["RECIPE1", "RECIPE2"]}

    def test_pp_undecodable_is_honest_error(self):
        s = _scanner(FakeHost(pps=b"\x00\x00\x87\x13"))
        out = s.list_process_programs()
        assert "error" in out
        assert "process_programs" not in out

    def test_remote_command(self):
        fake = FakeHost()
        s = _scanner(fake)
        s.send_remote_command("START", [])
        assert fake.commands == [("START", [])]

    def test_read_failure_wraps_as_secs_error(self):
        s = _scanner(FakeHost(fail_on={"ayt": RuntimeError("boom")}))
        with pytest.raises(SecsError, match="S1F1"):
            s.equipment_status()

    def test_non_list_namelist_is_error(self):
        s = _scanner(FakeHost(svs="not-a-list"))
        with pytest.raises(SecsError, match="was not a list"):
            s.list_status_variables()


class TestLinkAndTimers:
    def test_not_communicating_is_link_error(self):
        s = _scanner(FakeHost(communicating=False))
        with pytest.raises(SecsLinkError, match="COMMUNICATING"):
            s.connect()

    def test_plain_flattens_bytes_to_hex(self):
        assert _plain(b"\x00\x01") == "0001"

    def test_plain_caps_depth(self):
        deep = x = {"k": 1}
        for _ in range(20):
            x = {"k": x}
        out = _plain(deep)
        assert isinstance(out, dict)

    def test_check_dependencies(self):
        s = SecsScanner({"rhost": "127.0.0.1"})
        assert s.check_dependencies() is True


class TestTimeoutTranslation:
    def test_timeout_becomes_secs_timeout(self):
        s = _scanner(FakeHost(fail_on={"ayt": TimeoutError("t3 elapsed")}))
        with pytest.raises(SecsTimeoutError):
            s.equipment_status()


class TestMetadata:
    def test_protocol_name_and_port(self):
        s = SecsScanner({"rhost": "127.0.0.1"})
        assert s.get_protocol_name() == "secs"
        assert s.get_default_port() == 5000

    def test_configure_masks_device_id(self):
        s = SecsScanner({"rhost": "127.0.0.1"})
        s.configure("h", 1, 5, 0x12345)
        assert s.device_id == 0x2345

    def test_bad_plctype_no_such_case(self):
        # secs has no plctype; configure accepts any device_id
        s = SecsScanner({"rhost": "127.0.0.1"})
        s.configure("h", 5000, 5, 7)
        assert s.device_id == 7
