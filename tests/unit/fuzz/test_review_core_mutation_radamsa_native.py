"""Regression tests for radamsa_native review findings."""

import re

from oida.fuzz.core.mutation.radamsa_native import NativeRadamsaMutator


def test_num_mutate_hex_branch_reachable():
    outs = {NativeRadamsaMutator(s).num_mutate(b"addr=0x1a") for s in range(300)}
    assert all(re.fullmatch(rb"addr=0x[0-9a-f]+", o) for o in outs), outs
    assert b"addr=0xffffffff" in outs


def test_fuse_samples_registered_and_applied():
    m = NativeRadamsaMutator(1)
    m.add_sample(b"ABCDEFGH" * 4)
    assert "fuse_samples" in m.get_mutation_names()
    assert isinstance(m.apply_mutation("fuse_samples", b"12345678" * 4), bytes)
