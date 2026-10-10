"""--tls with an explicit -p must dial that port, not the TLS default (C1)."""

from argparse import Namespace
from unittest import mock

import pytest

from oida.protocols.mms.cli_runner import mms

pytestmark = pytest.mark.core


def _args(**over):
    base = dict(
        port=None,
        tls=True,
        tls_port=3782,
        quiet=True,
        debug=False,
        verbose=0,
        timeout=1,
    )
    base.update(over)
    return Namespace(**base)


def _port_for(user_port):
    with (
        mock.patch("oida.protocols.mms.cli_runner.MMSScanner") as scanner_cls,
        mock.patch.object(mms, "enum_host_info"),
        mock.patch.object(mms, "print_host_info"),
        mock.patch.object(mms, "_execute_scan"),
    ):
        scanner = scanner_cls.return_value
        scanner.connect.return_value = mock.MagicMock()
        inst = mms(_args(port=user_port), None, "127.0.0.1")
    return inst.results["port"], scanner_cls.call_args.args[0]


def test_explicit_default_port_is_not_switched_to_tls_port():
    port, args_dict = _port_for(102)
    assert port == 102
    assert args_dict["_port_explicit"] is True


def test_unset_port_switches_to_tls_port():
    port, args_dict = _port_for(None)
    assert port == 3782
    assert args_dict["_port_explicit"] is False


def test_parser_leaves_port_unset_so_tls_can_switch():
    """The CLI must keep the None sentinel: a parser default of 102 made an
    unset -p indistinguishable from an explicit -p 102."""
    import argparse
    from pathlib import Path

    import oida.protocols.mms as mms_pkg
    from oida.loader import ProtocolLoader

    loader = ProtocolLoader(str(Path(mms_pkg.__file__).parents[1]))
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="protocol")
    loader.load_proto_args("mms").proto_args(sub, [])
    assert sub.choices["mms"].parse_args(["127.0.0.1", "--tls"]).port is None
    assert sub.choices["mms"].parse_args(["127.0.0.1", "-p", "102"]).port == 102
