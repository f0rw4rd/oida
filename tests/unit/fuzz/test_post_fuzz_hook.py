"""The shared fuzz-loop teardown runs _post_fuzz_hook, and SMTP reports dropped cases.

SMTP closes a fuzz connection whose STARTTLS/AUTH handshake failed so the
payload never goes out pre-AUTH. The count of such cases used to be written
and never read, so a campaign where every handshake failed ended looking
clean.
"""

from types import SimpleNamespace
import pytest

from oida.fuzz.core.base_fuzzer import BaseFuzzer
from oida.fuzz.protocols.smtp import SMTPFuzzer


def _loop_stub(calls):
    return SimpleNamespace(
        _calibrate_timeouts=lambda log: None,
        _pre_fuzz_hook=lambda: None,
        _apply_mutation_seed=lambda: None,
        _post_fuzz_hook=lambda: calls.append("post"),
        config=SimpleNamespace(distribution_total=None, distribution_id=None, log_session=False),
        monitor=None,
        _test_case_manager=None,
    )


def test_post_hook_runs_after_the_loop():
    calls = []
    BaseFuzzer._run_fuzz_loop(_loop_stub(calls), None, lambda: calls.append("run"))
    assert calls == ["run", "post"]


def test_post_hook_runs_when_the_loop_raises():
    calls = []

    def run():
        raise RuntimeError("target gone")

    with pytest.raises(RuntimeError):
        BaseFuzzer._run_fuzz_loop(_loop_stub(calls), None, run)
    assert calls == ["post"]


def _smtp(failures):
    warnings = []
    fuzzer = object.__new__(SMTPFuzzer)
    fuzzer.log = SimpleNamespace(warning=warnings.append)
    if failures is not None:
        fuzzer._smtp_handshake_failures = failures
    return fuzzer, warnings


def test_smtp_reports_test_cases_the_handshake_dropped():
    fuzzer, warnings = _smtp(3)
    fuzzer._post_fuzz_hook()
    assert len(warnings) == 1
    assert warnings[0].startswith("3 test case(s) not delivered")


@pytest.mark.parametrize("failures", [0, None])
def test_smtp_stays_quiet_without_dropped_cases(failures):
    fuzzer, warnings = _smtp(failures)
    fuzzer._post_fuzz_hook()
    assert warnings == []
