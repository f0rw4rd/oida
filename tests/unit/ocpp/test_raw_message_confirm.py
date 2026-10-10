"""--raw-message is active traffic and must be confirm-gated (G2)."""

import argparse
from pathlib import Path
from unittest import mock

import pytest

import oida.protocols.ocpp as ocpp_pkg
from oida.loader import ProtocolLoader
from oida.protocols.ocpp import ocpp

pytestmark = pytest.mark.core


def _parse(argv):
    loader = ProtocolLoader(str(Path(ocpp_pkg.__file__).parents[1]))
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="protocol")
    std = argparse.ArgumentParser(add_help=False)
    std.add_argument("--debug", action="store_true")
    loader.load_proto_args("ocpp").proto_args(sub, [std])
    return sub.choices["ocpp"].parse_args(argv)


def _run(extra):
    args = _parse(["127.0.0.1", "--raw-message", '[2,"i","Reset",{}]', *extra])

    def fake(self):
        self.conn = mock.MagicMock()
        return True

    with (
        mock.patch.object(ocpp, "create_conn_obj", fake),
        mock.patch.object(ocpp, "enum_host_info", lambda s: None),
        mock.patch.object(ocpp, "_handle_boot_notification", lambda s: None, create=True),
        mock.patch.object(ocpp, "_handle_heartbeat", lambda s: None, create=True),
    ):
        inst = ocpp(args, None, "127.0.0.1")
    return inst


def test_raw_message_without_confirm_is_refused():
    inst = _run([])
    assert inst.results["success"] is False
    assert inst.results["data"].get("raw_message") is None
    assert inst.results["data"].get("refused") == "--raw-message requires --confirm"


def test_raw_message_with_confirm_is_sent():
    with mock.patch("oida.protocols.ocpp.OCPPScanner._send_and_receive", return_value=None):
        inst = _run(["--confirm"])
    assert inst.results["data"].get("raw_message") == {
        "sent": [2, "i", "Reset", {}],
        "received": None,
    }
