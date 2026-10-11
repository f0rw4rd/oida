"""Feature-flag coverage for SECS/GEM proto_args."""

import argparse


from oida.protocols.secs.proto_args import proto_args


def _parse(*flags):
    parent = argparse.ArgumentParser(add_help=False)
    main = argparse.ArgumentParser()
    subparsers = main.add_subparsers()
    proto_args(subparsers, [parent])
    return main.parse_args(["secs", "127.0.0.1", *flags])


class TestSecsProtoArgs:
    def test_target_positional(self):
        assert _parse().target == "127.0.0.1"

    def test_defaults(self):
        args = _parse()
        assert args.port == 5000
        assert args.timeout == 10
        assert args.device_id == 0
        assert args.read_svs is None
        assert args.read_ecs is None
        assert args.skip_survey is False
        assert args.remote_command is None

    def test_port(self):
        assert _parse("--port", "5001").port == 5001

    def test_device_id(self):
        assert _parse("--device-id", "17").device_id == 17

    def test_read_flags(self):
        assert _parse("--read-svs", "7001,7002").read_svs == "7001,7002"
        assert _parse("--read-ecs", "8001").read_ecs == "8001"

    def test_skip_survey(self):
        assert _parse("--skip-survey").skip_survey is True

    def test_remote_command_flag(self):
        args = _parse("--remote-command", "START", "--confirm")
        assert args.remote_command == "START"
        assert args.confirm is True

    def test_rcmd_param_repeatable(self):
        args = _parse("--rcmd-param", "A=1", "--rcmd-param", "B=2")
        assert args.rcmd_param == ["A=1", "B=2"]

    def test_confirm_flag_exists_no_fuzz(self):
        args = _parse("--confirm")
        assert args.confirm is True
        assert not hasattr(args, "fuzz")

    def test_no_output_flags_redeclared(self):
        from pathlib import Path

        src = Path("src/oida/protocols/secs/proto_args.py").read_text()
        assert "add_output_options" not in src
