"""Regression tests for the DICOM fuzzer review findings.

1. boofuzz Group drops its first value as the default, so the first listed
   lie (PDU length 0, element length 0xFFFFFFFF, sub-item length 0x40) was
   never transmitted.
2. P-DATA-TF cases were the first PDU on a fresh connection (no A-ASSOCIATE),
   so an SCP aborted before reaching the DIMSE / C-STORE parsers.
3. called_ae_title / calling_ae_title options were ignored.
"""

import struct

import boofuzz
from boofuzz import Session, Target

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections.base import MockConnectionFactory
from oida.fuzz.protocols.dicom import DICOMFuzzer


class _Capture(boofuzz.ITargetConnection):
    """Kernel/network boundary stand-in: records every send."""

    def __init__(self):
        self.sent = []

    def open(self):
        pass

    def close(self):
        pass

    def recv(self, max_bytes):
        return b""

    def send(self, data):
        self.sent.append(bytes(data))
        return len(data)

    @property
    def info(self):
        return "capture"


def _config(**overrides):
    config = FuzzerConfig(
        target_ip="127.0.0.1", target_port=104, protocol_type=ProtocolType.TCP, enumerate=False
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    for k, v in overrides.items():
        setattr(config, k, v)
    return config


def _fuzzer(**overrides):
    return DICOMFuzzer(config=_config(**overrides), connection_factory=MockConnectionFactory())


def _sent_cases(request):
    cap = _Capture()
    s = Session(
        target=Target(connection=cap),
        web_port=None,
        sleep_time=0,
        keep_web_open=False,
        db_filename=":memory:",  # a disk commit per case made this disk-bound
    )
    s.connect(request)
    s.fuzz()
    return cap.sent


def test_pdu_length_lie_sends_zero_length():
    cases = _sent_cases(_fuzzer()._build_pdu_length_lie())
    lengths = {struct.unpack(">I", d[2:6])[0] for d in cases}
    assert 0 in lengths
    assert 0xFFFFFFFF in lengths


def test_subitem_length_overflow_sends_all_listed_lengths():
    cases = _sent_cases(_fuzzer()._build_subitem_length_overflow())
    # abstract-syntax sub-item length Word sits right before the 17 UID bytes
    lens = {struct.unpack(">H", d[-19:-17])[0] for d in cases}
    assert {0x40, 0x100, 0x400, 0xFFFF} <= lens


def test_dimse_malformed_sends_ffffffff_element_length():
    cases = _sent_cases(_fuzzer()._build_dimse_malformed())
    # element length DWord (LE) precedes the 5-byte value "1.2.3"
    lens = {struct.unpack("<I", d[-9:-5])[0] for d in cases}
    assert 0xFFFFFFFF in lens
    assert {0, 0x10000, 1} <= lens


def test_pdata_cases_are_preceded_by_associate_rq():
    f = _fuzzer()
    for req in (f._build_dimse_malformed(), f._build_cstore_uid_traversal()):
        cases = _sent_cases(req)
        assert cases
        for d in cases:
            assert d[0] == 0x01, "first PDU on the connection must be A-ASSOCIATE-RQ"
            rest = d[6 + struct.unpack(">I", d[2:6])[0] :]
            assert rest[0] == 0x04, "P-DATA-TF follows the A-ASSOCIATE-RQ"


def test_ae_title_options_reach_associate_rq():
    f = _fuzzer(protocol_options={"called_ae_title": "STORESCP", "calling_ae_title": "MYSCU"})
    for req in (f._build_baseline(), f._build_pdu_length_lie(), f._build_dimse_malformed()):
        data = req.render()
        assert b"STORESCP        MYSCU           " in data
        assert b"ANY-SCP" not in data
