"""An EtherCAT scan that finds no slave must not report success (S9)."""

from argparse import Namespace
from unittest import mock

import pytest

import oida.protocols.ethercat as ec
from oida.protocols.ethercat.cli_runner import ethercat

pytestmark = pytest.mark.core

BASE = dict(
    port=None, quiet=True, debug=False, verbose=0, timeout=1, interface="eth9", confirm=False
)


def _run(slave_count):
    info = {"interface": "eth9", "slave_count": slave_count}
    with (
        mock.patch("oida.utils.permissions.check_raw_socket_capability", return_value=(True, "")),
        # eth9 need not exist on the test host; the kernel-level interface
        # check runs before the scanner is built.
        mock.patch(
            "oida.utils.interface_check.validate_capture_interface", return_value=(True, "")
        ),
        mock.patch.object(ec.EtherCATScanner, "check_dependencies", return_value=True),
        mock.patch.object(ec.EtherCATScanner, "connect", return_value=mock.MagicMock()),
        mock.patch.object(ec.EtherCATScanner, "disconnect"),
        mock.patch.object(ec.EtherCATScanner, "_get_network_info", return_value=info),
        mock.patch.object(ec.EtherCATScanner, "discover", return_value={}),
    ):
        return ethercat(Namespace(**BASE), None, "eth9")


def test_zero_slaves_fails_the_run():
    r = _run(0)
    assert r.results["success"] is False
    assert "no EtherCAT slave" in r.results["error"]


def test_slaves_found_succeeds():
    r = _run(2)
    assert r.results["success"] is True
