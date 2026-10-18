"""Regression tests for the predictable-value samplers."""

from oida.fuzz.analysis.predictability import PredictabilityPattern
from oida.fuzz.analysis.sampler import ISNSampleResult, ISNSampler

_ISNS = [(i * 2654435761) % 2**32 for i in range(32)]


def test_all_zero_ip_id_is_not_a_predictable_finding():
    # Linux sets IP-ID 0 on DF SYN-ACKs: the field is unused, not a constant.
    _, ip_v = ISNSampleResult(isns=_ISNS, ip_ids=[], rfc6864_zero_ids=32).analyze()
    assert ip_v.predictable is False
    assert ip_v.pattern != PredictabilityPattern.CONSTANT
    assert ip_v.severity == "info"


def test_run_reports_zero_ip_id_without_fail(monkeypatch):
    s = ISNSampler("192.0.2.1", 502)
    monkeypatch.setattr(
        s, "sample", lambda: ISNSampleResult(isns=_ISNS, ip_ids=[], rfc6864_zero_ids=32)
    )
    fails = []
    monkeypatch.setattr(s._log, "fail", lambda m, *a, **k: fails.append(m))
    report = s.run()
    assert not report["ip_id"].predictable
    assert not any("IP-ID" in m for m in fails)


def test_nonzero_constant_ip_id_still_flagged():
    _, ip_v = ISNSampleResult(isns=_ISNS, ip_ids=[0x1234] * 32).analyze()
    assert ip_v.predictable and ip_v.pattern == PredictabilityPattern.CONSTANT
