"""Regression tests from the pre-release review (mtconnect)."""

import argparse
from unittest.mock import MagicMock, patch

import pytest

from oida.protocols.mtconnect import scanner as sc
from oida.protocols.mtconnect.cli_runner import mtconnect
from oida.protocols.mtconnect.scanner import MTConnectScanner

pytestmark = pytest.mark.core

NS = b"urn:mtconnect.org:MTConnectDevices:2.0"


def _resp(body: bytes):
    r = MagicMock()
    r.iter_content.return_value = [body[i : i + 8192] for i in range(0, len(body), 8192)]
    r.raise_for_status.return_value = None
    return r


def test_doctype_after_long_prolog_is_refused():
    body = (
        b'<?xml version="1.0"?><!--' + b"A" * 5000 + b"-->"
        b'<!DOCTYPE MTConnectDevices [<!ENTITY a "PWNED">]>'
        b'<MTConnectDevices xmlns="' + NS + b'"><Devices>'
        b'<Device name="&a;" uuid="u"/></Devices></MTConnectDevices>'
    )
    s = MTConnectScanner({"rhost": "127.0.0.1"})
    s.configure("127.0.0.1", 5000, False)
    with patch("requests.get", return_value=_resp(body)):
        with pytest.raises(ValueError, match="DTD"):
            s.probe()


def test_ipv6_literal_is_bracketed():
    s = MTConnectScanner({"rhost": "127.0.0.1"})
    s.configure("::1", 5000, False)
    assert s.base_url == "http://[::1]:5000"
    s.configure("[::1]", 5000, True)
    assert s.base_url == "https://[::1]:5000"


def _runner(tls: bool):
    inst = mtconnect.__new__(mtconnect)
    inst.args = argparse.Namespace(
        tls=tls, port=5000, timeout=5, tls_insecure=False, tls_ca=None,
        current=False, sample=False, assets=False, count=100,
    )  # fmt: skip
    inst.default_port = 5000
    inst.host = "agent.plant.example"
    inst.ip = "10.1.2.3"
    inst.logger = MagicMock()
    inst.results = {"success": None, "error": None, "data": {}}
    inst._mtc_document_seen = False
    inst._convert_args_to_dict = lambda: {"rhost": "10.1.2.3"}
    return inst


@pytest.mark.parametrize("tls,expected", [(True, "agent.plant.example"), (False, "10.1.2.3")])
def test_url_host_follows_tls(tls, expected):
    inst = _runner(tls)
    seen = {}
    orig = sc.MTConnectScanner.configure

    def spy(self, host, *a, **k):
        seen["host"] = host
        return orig(self, host, *a, **k)

    with (
        patch.object(sc.MTConnectScanner, "configure", spy),
        patch.object(sc.MTConnectScanner, "probe", side_effect=ValueError("stop")),
    ):
        inst.proto_flow()
    assert seen["host"] == expected
