"""Global radamsa/seed state must not leak between fuzzer instances."""

import warnings

import pytest

from oida.fuzz.core.base_fuzzer import BaseFuzzer
from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.core.mutation.config import (
    MutationStrategy,
    disable_radamsa,
    enable_radamsa,
    get_mutation_seed,
    is_radamsa_enabled,
    set_mutation_seed,
)


class _Fuzzer(BaseFuzzer):
    def _define_protocol(self) -> None:
        pass


def _config(**kw) -> FuzzerConfig:
    return FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=15502,
        protocol="stub",
        web_interface=False,
        log_session=False,
        console_output=False,
        **kw,
    )


@pytest.fixture(autouse=True)
def _restore_globals():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        yield
        disable_radamsa()
        set_mutation_seed(None)


def test_second_fuzzer_does_not_inherit_radamsa_or_seed():
    enable_radamsa(500)
    set_mutation_seed(42)

    _Fuzzer(_config(), mutation_strategy=MutationStrategy(use_radamsa=False))

    assert not is_radamsa_enabled()
    assert get_mutation_seed() is None


def test_configured_seed_still_applied():
    _Fuzzer(_config(seed=7), mutation_strategy=MutationStrategy(use_radamsa=False))
    assert get_mutation_seed() == 7
