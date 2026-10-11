"""A GOOSE capture that never listened must fail the run (S6)."""

from argparse import Namespace
from unittest import mock

import pytest

import oida.protocols.goose as goose_mod
from oida.protocols.goose.cli_runner import goose

pytestmark = pytest.mark.core


def _args():
    args = Namespace(
        interface="lo",
        gocb_ref="LD/LLN0$GO$gcb",
        mms_enum=None,
        rgoose=False,
        timeout=1,
        quiet=True,
        debug=False,
        verbose=0,
        port=None,
        tls=False,
    )
    setattr(args, "gocb-ref", "LD/LLN0$GO$gcb")
    return args


def _run(lib):
    with (
        mock.patch.object(goose_mod, "_pyiec61850_goose", lib),
        mock.patch(
            "oida.protocols.goose.cli_runner.check_raw_socket_capability",
            return_value=(True, ""),
        ),
    ):
        return goose(_args(), None, "lo")


def test_subscriber_that_never_starts_fails_the_run():
    sub = mock.MagicMock()
    sub.is_running = False
    lib = mock.MagicMock()
    lib.GooseSubscriber.return_value = sub
    r = _run(lib)
    assert r.results["success"] is False
    assert "failed to start" in r.results["error"]


def test_capture_exception_fails_the_run():
    lib = mock.MagicMock()
    lib.GooseSubscriber.side_effect = RuntimeError("socket open failed")
    r = _run(lib)
    assert r.results["success"] is False
    assert "socket open failed" in r.results["error"]
