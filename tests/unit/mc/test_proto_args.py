"""Feature-flag coverage for MC proto_args."""

import argparse

import pytest

from oida.protocols.mc.proto_args import proto_args


def _parse(*flags):
    parent = argparse.ArgumentParser(add_help=False)
    main = argparse.ArgumentParser()
    subparsers = main.add_subparsers()
    proto_args(subparsers, [parent])
    return main.parse_args(["mc", "127.0.0.1", *flags])


class TestMcProtoArgs:
    def test_target_positional(self):
        assert _parse().target == "127.0.0.1"

    def test_defaults(self):
        args = _parse()
        assert args.port == 5007
        assert args.timeout == 5
        assert args.plc_type == "Q"
        assert args.read_words is None
        assert args.read_bits is None
        assert args.clear_mode == 0
        assert args.force_exec is False
        assert args.mc_password == ""

    def test_port(self):
        assert _parse("--port", "5008").port == 5008

    def test_plc_type(self):
        assert _parse("--plc-type", "iQ-R").plc_type == "iQ-R"
        assert _parse("--plc-type", "L").plc_type == "L"

    def test_plc_type_invalid_rejected(self):
        with pytest.raises(SystemExit):
            _parse("--plc-type", "S7")

    def test_read_flags(self):
        assert _parse("--read-words", "D100:10").read_words == "D100:10"
        assert _parse("--read-bits", "M0:16").read_bits == "M0:16"

    def test_remote_flags(self):
        args = _parse(
            "--remote-run",
            "--clear-mode",
            "2",
            "--force-exec",
            "--remote-stop",
            "--remote-pause",
            "--remote-reset",
            "--remote-latchclear",
            "--remote-lock",
            "--remote-unlock",
            "--mc-password",
            "1234",
        )
        assert args.remote_run is True
        assert args.clear_mode == 2
        assert args.force_exec is True
        assert args.remote_stop is True
        assert args.remote_pause is True
        assert args.remote_reset is True
        assert args.remote_latchclear is True
        assert args.remote_lock is True
        assert args.remote_unlock is True
        assert args.mc_password == "1234"

    def test_confirm_flag_exists_no_fuzz(self):
        args = _parse("--confirm")
        assert args.confirm is True
        assert not hasattr(args, "fuzz")

    def test_no_output_flags_redeclared(self):
        from pathlib import Path

        src = Path("src/oida/protocols/mc/proto_args.py").read_text()
        assert "add_output_options" not in src
