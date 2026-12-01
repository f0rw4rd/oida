"""Regression tests from the pre-release review (iolink)."""

import pytest
import requests

from oida.protocols.iolink import scanner as scanner_mod
from oida.protocols.iolink.scanner import IOLinkError, IOLinkScanner

pytestmark = pytest.mark.core


def test_ipv6_literal_is_bracketed():
    s = IOLinkScanner({"rhost": "::1"})
    s.configure("::1", 80, 5)
    assert s.base_url == "http://[::1]:80"
    s.configure("[::1]", 80, 5)
    assert s.base_url == "http://[::1]:80"


class _EndlessResponse:
    """A hostile master streaming forever; .content must never be touched."""

    status_code = 200

    def __init__(self):
        self.chunks_served = 0
        self.closed = False

    @property
    def content(self):
        raise AssertionError("whole body read via .content (cap applied too late)")

    @property
    def text(self):
        raise AssertionError("whole body read via .text (cap applied too late)")

    def iter_content(self, chunk_size=1):
        while True:
            self.chunks_served += 1
            yield b"x" * chunk_size
            if self.chunks_served > 10_000:
                raise AssertionError("scanner kept reading past the cap")

    def close(self):
        self.closed = True


def test_size_cap_stops_reading_at_the_cap(monkeypatch):
    resp = _EndlessResponse()
    monkeypatch.setattr(requests, "post", lambda *a, **k: resp)
    s = IOLinkScanner({"rhost": "127.0.0.1"})
    s.configure("127.0.0.1", 80, 5)
    with pytest.raises(IOLinkError, match="response size cap"):
        s.request("/gettree")
    assert resp.closed
    assert resp.chunks_served * 8192 <= scanner_mod.MAX_RESPONSE_BYTES + 2 * 8192
