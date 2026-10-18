"""Regression tests for primitives/dynamic.py: value_func runs once per frame."""

from boofuzz import Block, Request, Size, Static

from oida.fuzz.primitives.dynamic import DynamicBytes, DynamicDWord, DynamicWord


class Counter:
    def __init__(self):
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return self.calls


def _request(field):
    return Request(
        "r",
        children=(
            Size("len", block_name="b", length=1),
            Block("b", children=(field, Static("x", b"\xaa"))),
        ),
    )


def test_size_double_render_advances_counter_once_per_frame():
    c = Counter()
    r = _request(DynamicWord("id", c, endian=">"))
    assert r.render() == b"\x03\x00\x01\xaa"
    assert r.render() == b"\x03\x00\x02\xaa"
    assert c.calls == 2


def test_dword_sequence_numbers_are_consecutive():
    c = Counter()
    r = _request(DynamicDWord("seq", c, endian="<"))
    seqs = [int.from_bytes(r.render()[1:5], "little") for _ in range(3)]
    assert seqs == [1, 2, 3]


def test_dynamic_bytes_once_per_frame():
    n = []

    def f():
        n.append(1)
        return bytes([len(n)])

    r = _request(DynamicBytes("b", f))
    assert r.render() == b"\x02\x01\xaa"
    assert r.render() == b"\x02\x02\xaa"


def test_enumeration_repr_len_do_not_burn_values():
    c = Counter()
    w = DynamicWord("id", c, endian=">", fuzzable=True)
    list(w.get_mutations())
    w.get_num_mutations()
    repr(w)
    len(w)
    assert c.calls == 0
    r = _request(w)
    assert r.render() == b"\x03\x00\x01\xaa"


def test_direct_field_render_calls_each_time():
    c = Counter()
    w = DynamicWord("id", c, endian=">")
    assert w.render() == b"\x00\x01"
    assert w.render() == b"\x00\x02"
