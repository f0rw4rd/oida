"""Feature-flag coverage for MTConnect proto_args."""

import argparse

from oida.protocols.mtconnect.proto_args import proto_args


def _parse(*flags):
    parent = argparse.ArgumentParser(add_help=False)
    main = argparse.ArgumentParser()
    subparsers = main.add_subparsers()
    proto_args(subparsers, [parent])
    return main.parse_args(["mtconnect", "127.0.0.1", *flags])


class TestMTConnectProtoArgs:
    def test_target_positional(self):
        assert _parse().target == "127.0.0.1"

    def test_defaults(self):
        args = _parse()
        assert args.port == 5000
        assert args.timeout == 10
        assert args.tls is False
        assert args.count == 100

    def test_port(self):
        assert _parse("--port", "5001").port == 5001

    def test_tls_flag(self):
        assert _parse("--tls").tls is True

    def test_discovery_flags(self):
        assert _parse("--current").current is True
        assert _parse("--sample").sample is True
        assert _parse("--assets").assets is True

    def test_count(self):
        assert _parse("--sample", "-n", "50").count == 50
        assert _parse("--sample", "--count", "50").count == 50
        assert _parse("--tls").tls is True

    def test_confirm_flag_exists_no_fuzz(self):
        # Read-only protocol: --confirm plumbing present, no --fuzz surface.
        args = _parse("--confirm")
        assert args.confirm is True
        assert not hasattr(args, "fuzz")

    def test_no_output_flags_redeclared(self):
        # Globals live on the main parser (cli.py); a protocol that re-declares
        # them breaks interop (see fhir/hart conventions).
        from pathlib import Path

        src = Path("src/oida/protocols/mtconnect/proto_args.py").read_text()
        assert "add_output_options" not in src
