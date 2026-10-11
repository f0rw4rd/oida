"""Feature-flag coverage for FINS proto_args."""

import argparse

from oida.protocols.fins.proto_args import proto_args


def _parse(*flags):
    parent = argparse.ArgumentParser(add_help=False)
    main = argparse.ArgumentParser()
    subparsers = main.add_subparsers()
    proto_args(subparsers, [parent])
    return main.parse_args(["fins", "127.0.0.1", *flags])


class TestFinsProtoArgs:
    def test_target_positional(self):
        assert _parse().target == "127.0.0.1"

    def test_defaults(self):
        args = _parse()
        assert args.port == 9600
        assert args.timeout == 5
        assert args.transport == "udp"
        assert args.read_words is None
        assert args.read_bits is None

    def test_port(self):
        assert _parse("--port", "9601").port == 9601

    def test_transport_choices(self):
        assert _parse("--transport", "tcp").transport == "tcp"
        assert _parse("--transport", "udp").transport == "udp"

    def test_transport_invalid_rejected(self):
        import pytest

        with pytest.raises(SystemExit):
            _parse("--transport", "sctp")

    def test_read_words_spec(self):
        assert _parse("--read-words", "DM:100:10").read_words == "DM:100:10"

    def test_read_bits_spec(self):
        assert _parse("--read-bits", "CIO:0:0:16").read_bits == "CIO:0:0:16"

    def test_confirm_flag_exists_no_fuzz(self):
        args = _parse("--confirm")
        assert args.confirm is True
        assert not hasattr(args, "fuzz")

    def test_no_output_flags_redeclared(self):
        from pathlib import Path

        src = Path("src/oida/protocols/fins/proto_args.py").read_text()
        assert "add_output_options" not in src
