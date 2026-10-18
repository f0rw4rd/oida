"""CLI options must reach the fuzzer config (cli-wiring group).

run_fuzzing is driven for real; only FuzzerConfig construction inside the
application layer is intercepted, so the captured kwargs are exactly what the
fuzzer would be configured with.
"""

import pytest

from oida import fuzz_cli
from oida.cli import gen_cli_args

pytestmark = pytest.mark.fuzz


class _Stop(Exception):
    pass


def _parse(*argv):
    return gen_cli_args().parse_args(["fuzz", *argv])


@pytest.fixture
def config_kwargs(monkeypatch):
    import oida.fuzz.core.application as app

    captured = {}

    def recorder(**kwargs):
        captured.update(kwargs)
        raise _Stop()

    monkeypatch.setattr(app, "FuzzerConfig", recorder)
    return captured


def _run(args, protocol, target):
    try:
        fuzz_cli.run_fuzzing(args, protocol, target)
    except _Stop:
        pass


def test_max_depth_reaches_config(config_kwargs, tmp_path):
    args = _parse("modbus", "127.0.0.1", "--max-depth", "2", "--session", str(tmp_path / "s"))
    _run(args, "modbus", "127.0.0.1")
    assert config_kwargs["max_depth"] == 2
    assert config_kwargs["only_depth"] is None


def test_only_depth_reaches_config(config_kwargs, tmp_path):
    args = _parse("modbus", "127.0.0.1", "-D", "3", "--session", str(tmp_path / "s"))
    _run(args, "modbus", "127.0.0.1")
    assert config_kwargs["only_depth"] == 3
    assert config_kwargs["max_depth"] is None


def test_index_end_and_web_settings_reach_config(config_kwargs, tmp_path):
    args = _parse("modbus", "127.0.0.1", "--session", str(tmp_path / "s"))
    args.index_end = 500
    args.web_port = 27001
    args.web_interface = False
    _run(args, "modbus", "127.0.0.1")
    assert config_kwargs["index_end"] == 500
    assert config_kwargs["web_port"] == 27001
    assert config_kwargs["web_interface"] is False


def test_serial_target_keeps_baud(config_kwargs, tmp_path):
    args = _parse("modbus_rtu", "/dev/ttyUSB0:19200", "--session", str(tmp_path / "s"))
    _run(args, "modbus_rtu", "/dev/ttyUSB0:19200")
    assert config_kwargs["target_ip"] == "/dev/ttyUSB0:19200"


def test_rtu_over_tcp_target_still_splits_port(config_kwargs, tmp_path):
    args = _parse(
        "modbus_rtu", "10.0.0.5:1502", "-O", "transport=tcp", "--session", str(tmp_path / "s")
    )
    _run(args, "modbus_rtu", "10.0.0.5:1502")
    assert config_kwargs["target_ip"] == "10.0.0.5"
    assert config_kwargs["target_port"] == 1502


def test_repeated_header_options_accumulate():
    opts = fuzz_cli.parse_protocol_options(["header=X-A:1", "header=X-B:2", "methods=GET"])
    assert opts == {"header": "X-A:1,X-B:2", "methods": "GET"}


def test_repeated_other_options_keep_last_value():
    assert fuzz_cli.parse_protocol_options(["n=1", "n=2"]) == {"n": 2}


def test_accumulated_headers_all_reach_http_fuzzer_headers():
    """The accumulated form is what the HTTP fuzzer parses into separate headers."""
    from oida.fuzz.core.config import FuzzerConfig
    from oida.fuzz.protocols.http_protocol import HTTPFuzzer

    opts = fuzz_cli.parse_protocol_options(["header=X-A:1", "header=X-B:a,b"])
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=80, protocol_options=opts)
    fuzzer = HTTPFuzzer.__new__(HTTPFuzzer)
    fuzzer.custom_headers = []
    fuzzer.log = type(
        "L",
        (),
        {
            "display": staticmethod(lambda *a, **k: None),
            "warning": staticmethod(lambda *a, **k: None),
        },
    )()
    fuzzer._load_custom_headers(cfg)
    assert fuzzer.custom_headers == [("X-A", "1"), ("X-B", "a,b")]
