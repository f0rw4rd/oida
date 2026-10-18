"""Round-2 regression tests for the ICMP fuzzer."""

from unittest import mock

import pytest

from oida.fuzz.protocols.icmp import ICMPFuzzer

pytestmark = pytest.mark.core


def _build(opts):
    reqs = {}

    class _Session:
        def connect(self, r):
            reqs[r.name] = r

        def __getattr__(self, k):
            return mock.MagicMock()

    f = ICMPFuzzer.__new__(ICMPFuzzer)
    f._session = _Session()
    f.config = mock.MagicMock()
    f.config.get_option = lambda k, d=None: opts.get(k, d)
    f._enabled_requests = None
    f._disabled_requests = set()
    f._define_protocol()
    return reqs


def test_include_data_false_defines_protocol():
    reqs = _build({"include_data": False})
    # type, code, checksum, id, seq only: no payload
    assert len(reqs["ICMP_Echo_Request"].render()) == 8
    assert len(reqs["ICMP_Echo_Reply"].render()) == 8
    assert len(_build({"include_data": True})["ICMP_Echo_Request"].render()) > 8
