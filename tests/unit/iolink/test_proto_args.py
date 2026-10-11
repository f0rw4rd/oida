"""Feature-flag coverage for IO-Link proto_args."""

import argparse

from oida.protocols.iolink.proto_args import proto_args


def _parse(*flags):
    parent = argparse.ArgumentParser(add_help=False)
    main = argparse.ArgumentParser()
    subparsers = main.add_subparsers()
    proto_args(subparsers, [parent])
    return main.parse_args(["iolink", "127.0.0.1", *flags])


class TestIOLinkProtoArgs:
    def test_target_positional(self):
        assert _parse().target == "127.0.0.1"

    def test_defaults(self):
        args = _parse()
        assert args.port == 80
        assert args.timeout == 10
        assert args.device_detail is False
        assert not hasattr(args, "flavor")

    def test_port(self):
        assert _parse("--port", "8085").port == 8085

    def test_flavor_flag_removed(self, capsys):
        # Only the ifm IoT Core API is supported; the rest dialect is gone.
        import pytest

        with pytest.raises(SystemExit):
            _parse("--flavor", "rest")

    def test_help_marks_experimental(self):
        main = argparse.ArgumentParser()
        subparsers = main.add_subparsers()
        proto_args(subparsers, [argparse.ArgumentParser(add_help=False)])
        sub = subparsers.choices["iolink"]
        text = sub.format_help()
        assert "EXPERIMENTAL" in text
        assert "IoT Core" in text
        assert "Balluff" not in text and "Turck" not in text

    def test_device_detail_flag(self):
        assert _parse("--device-detail").device_detail is True

    def test_confirm_flag_exists_no_fuzz(self):
        args = _parse("--confirm")
        assert args.confirm is True
        assert not hasattr(args, "fuzz")

    def test_no_output_flags_redeclared(self):
        from pathlib import Path

        src = Path("src/oida/protocols/iolink/proto_args.py").read_text()
        assert "add_output_options" not in src
