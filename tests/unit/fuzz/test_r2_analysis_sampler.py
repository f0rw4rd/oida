"""Round-2 regressions for the predictable-value samplers."""

import socket
import threading

from oida.fuzz.analysis.predictability import PredictabilityPattern
from oida.fuzz.analysis.sampler import DNSTxidSampler, ISNSampleResult

_ISNS = [(i * 2654435761) % 2**32 for i in range(32)]


def test_non_df_constant_zero_ip_id_is_a_finding():
    _, v = ISNSampleResult(isns=_ISNS, ip_ids=[0] * 32).analyze()
    assert v.predictable is True
    assert v.pattern == PredictabilityPattern.CONSTANT


def test_df_zero_ip_id_still_not_a_finding():
    _, v = ISNSampleResult(isns=_ISNS, ip_ids=[], rfc6864_zero_ids=32).analyze()
    assert v.predictable is False


def test_live_reply_echoes_full_query_with_qr():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.close()
    s = DNSTxidSampler(bind_host="127.0.0.1", bind_port=port, count=1, timeout=5.0)
    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03abc\x00\x00\x01\x00\x01"
    got = {}

    def client():
        c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.settimeout(3)
        for _ in range(50):
            c.sendto(query, ("127.0.0.1", port))
            try:
                got["r"], _ = c.recvfrom(4096)
                break
            except socket.timeout:
                continue
        c.close()

    t = threading.Thread(target=client)
    t.start()
    res = s.collect()
    t.join()
    assert res is not None and res.txids == [0x1234]
    r = got["r"]
    assert r[2] & 0x80 and r[:2] == query[:2]
    assert r[12:] == query[12:]
