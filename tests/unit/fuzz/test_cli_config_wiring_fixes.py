"""Regression tests for fuzzer CLI/config wiring bugs.

* --max-depth / --only-depth must survive run_fuzzing's config wrapper.
* A protocol's setup_custom_monitors() set must carry --restart-command.
* snmpv1 --enable/--disable must gate its requests 1:1.
* MMS IED-mode requests are listable and gated; MMS draws from self.rng.
* The global mutation seed must not leak between fuzzer instances.
"""

import pytest

from oida import fuzz_cli
from oida.fuzz.core.application import FuzzerApplication
from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.core.mutation import get_mutation_seed, set_mutation_seed
from oida.fuzz.protocols import PROTOCOL_FUZZERS
from oida.cli import gen_cli_args

pytestmark = pytest.mark.core


def _config(proto_type=ProtocolType.TCP, port=0, **overrides):
    config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=port, protocol_type=proto_type, enumerate=False
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    for key, value in overrides.items():
        setattr(config, key, value)
    return config


def _build(proto, **overrides):
    cls = PROTOCOL_FUZZERS[proto]
    if cls is None:
        pytest.skip(f"{proto} fuzzer unavailable")
    ptype = ProtocolType.UDP if proto in ("snmpv1", "coap") else ProtocolType.TCP
    return cls(config=_config(ptype, **overrides), connection_factory=MockConnectionFactory())


@pytest.fixture(autouse=True)
def _restore_mutation_seed():
    saved = get_mutation_seed()
    yield
    set_mutation_seed(saved)


# --- 1. depth flags ---------------------------------------------------------


class TestDepthFlagsReachApplication:
    @pytest.fixture
    def captured(self, monkeypatch):
        box = {}

        def fake_run_command(self, wrapped):
            box["wrapped"] = wrapped
            return 0

        monkeypatch.setattr(FuzzerApplication, "run_command", fake_run_command)
        return box

    def _run(self, *argv):
        args = gen_cli_args().parse_args(["fuzz", *argv])
        assert fuzz_cli.run_fuzzing(args, "modbus", "127.0.0.1") == 0

    def test_max_depth_reaches_wrapper(self, captured):
        self._run("modbus", "127.0.0.1", "--max-depth", "1")
        assert captured["wrapped"].max_depth == 1
        assert captured["wrapped"].only_depth is None

    def test_only_depth_reaches_wrapper(self, captured):
        self._run("modbus", "127.0.0.1", "--only-depth", "2")
        assert captured["wrapped"].only_depth == 2
        assert captured["wrapped"].max_depth is None

    def test_default_has_no_depth_limit(self, captured):
        self._run("modbus", "127.0.0.1")
        assert captured["wrapped"].max_depth is None
        assert captured["wrapped"].only_depth is None

    @pytest.mark.parametrize(
        "flag,attr", [("--max-depth", "max_depth"), ("--only-depth", "only_depth")]
    )
    def test_depth_lands_in_fuzzer_config(self, monkeypatch, flag, attr):
        """Through the real run_command config build (FuzzerConfig kwargs)."""
        import oida.fuzz.core.application as appmod

        seen = {}

        def spy(*a, **kw):
            seen.update(kw)
            raise ConnectionError("stop before building a fuzzer")

        monkeypatch.setattr(appmod, "FuzzerConfig", spy)
        args = gen_cli_args().parse_args(["fuzz", "modbus", "127.0.0.1", flag, "1"])
        fuzz_cli.run_fuzzing(args, "modbus", "127.0.0.1")
        assert seen[attr] == 1


# --- 2. restart arming on custom monitors -----------------------------------


class TestRestartArmedOnCustomMonitors:
    @pytest.mark.parametrize("proto", ["vnc", "mms", "s7comm", "coap", "snmpv1"])
    def test_active_monitors_carry_restart_command(self, proto):
        fuzzer = _build(proto, restart_command=["restart-target.sh"], restart_delay=3.0)
        monitors = [m for m in fuzzer.monitor.monitors if hasattr(m, "restart_command")]
        assert monitors, f"{proto}: no restartable monitor in the active set"
        for m in monitors:
            assert m.restart_command == ["restart-target.sh"]
            assert m.restart_delay == 3.0
            assert m.command_runner is not None

    def test_no_restart_command_leaves_monitors_unarmed(self):
        fuzzer = _build("vnc")
        for m in fuzzer.monitor.monitors:
            assert not getattr(m, "restart_command", None)


# --- 3. snmpv1 gating --------------------------------------------------------


def _connected(fuzzer):
    session = fuzzer.session
    return {n.name for n in session.nodes.values()} - {session.root.name}


class TestSnmpv1Gating:
    def test_default_connects_every_advertised_request(self):
        fuzzer = _build("snmpv1")
        advertised = {d.name for d in PROTOCOL_FUZZERS["snmpv1"].get_request_definitions()}
        # SetRequest additionally needs enable_set
        assert _connected(fuzzer) == advertised - {"SNMP_SetRequest"}

    def test_disable_drops_trap(self):
        fuzzer = _build("snmpv1", disabled_requests=["SNMP_Trap"])
        names = _connected(fuzzer)
        assert "SNMP_Trap" not in names
        assert "SNMP_GetRequest" in names

    def test_enable_selects_only_that_request(self):
        fuzzer = _build("snmpv1", enabled_requests=["SNMP_Trap"])
        assert _connected(fuzzer) == {"SNMP_Trap"}

    def test_enable_none_trips_empty_session_guard(self):
        fuzzer = _build("snmpv1", enabled_requests=["__none__"])
        with pytest.raises(ConnectionError, match=r"Nothing to fuzz"):
            _ = fuzzer.session


# --- 4. MMS IED gating -------------------------------------------------------

IED = {"MMS_IED_GOOSE", "MMS_IED_Setting_Groups", "MMS_IED_Disturbance_Records"}
IED_NODES = {"ied_goose", "ied_setting_groups", "ied_disturbance_records"}


class TestMmsIedGating:
    def test_ied_requests_are_listed(self):
        names = {d.name for d in PROTOCOL_FUZZERS["mms"].get_request_definitions()}
        assert IED <= names

    def _ied_nodes(self, **overrides):
        fuzzer = _build("mms", **overrides)
        return _connected(fuzzer) & IED_NODES

    def test_ied_mode_connects_all_three(self):
        assert self._ied_nodes(protocol_options={"ied_mode": True}) == IED_NODES

    def test_without_ied_mode_none_connect(self):
        assert self._ied_nodes() == set()

    def test_disable_drops_one(self):
        nodes = self._ied_nodes(
            protocol_options={"ied_mode": True}, disabled_requests=["MMS_IED_GOOSE"]
        )
        assert nodes == IED_NODES - {"ied_goose"}

    def test_enable_selects_one(self):
        nodes = self._ied_nodes(
            protocol_options={"ied_mode": True}, enabled_requests=["MMS_IED_Setting_Groups"]
        )
        assert nodes == {"ied_setting_groups"}


# --- 5. RNG / seed -----------------------------------------------------------


def _mms_payloads(fuzzer):
    out = []
    for _ in range(20):
        out.append(fuzzer._create_mms_data_value("integer"))
        out.append(fuzzer._create_mms_data_value("boolean"))
        out.append(fuzzer._create_variable_specification())
    return out


class TestSeeding:
    def test_same_seed_same_mms_payloads(self):
        a = _build("mms", seed=1234)
        b = _build("mms", seed=1234)
        assert _mms_payloads(a) == _mms_payloads(b)

    def test_interleaved_global_random_does_not_perturb(self):
        import random

        a = _build("mms", seed=99)
        b = _build("mms", seed=99)
        pa = _mms_payloads(a)
        random.random()  # unrelated global draw must not matter
        assert pa == _mms_payloads(b)

    def test_different_seeds_differ(self):
        assert _mms_payloads(_build("mms", seed=1)) != _mms_payloads(_build("mms", seed=2))

    def test_unseeded_fuzzer_does_not_inherit_previous_seed(self):
        _build("mms", seed=4242)
        assert get_mutation_seed() == 4242
        _build("mms", seed=None)
        assert get_mutation_seed() is None

    def test_seed_reasserted_before_fuzz_loop(self):
        a = _build("mms", seed=111)
        _build("mms", seed=222)  # last-wins would leave 222 active
        assert get_mutation_seed() == 222
        a._apply_mutation_seed()
        assert get_mutation_seed() == 111


# --- other module-global random uses in fuzzers ----------------------------


def test_no_module_global_random_in_protocol_fuzzers():
    import pathlib
    import re

    root = pathlib.Path(fuzz_cli.__file__).parent / "fuzz" / "protocols"
    pat = re.compile(
        r"(?<![\w.])random\.(randint|choice|random|randrange|shuffle|sample|getrandbits)\("
    )
    offenders = [
        f"{p.relative_to(root)}:{i}"
        for p in root.rglob("*.py")
        for i, line in enumerate(p.read_text().splitlines(), 1)
        if pat.search(line)
    ]
    assert not offenders, offenders
