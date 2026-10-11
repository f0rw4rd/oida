"""Overlapping target specs must not queue the same target twice.

`10.0.0.1-5,10.0.0.3` used to expand to six targets, so .3 was scanned
twice and concurrently (CODE_REVIEW C4). parse_targets() keeps the first
occurrence and the operator's order.
"""

from oida.targets import parse_targets


def test_overlapping_range_and_host():
    assert parse_targets("10.0.0.1-5,10.0.0.3") == [
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.3",
        "10.0.0.4",
        "10.0.0.5",
    ]


def test_first_occurrence_order_kept():
    assert parse_targets("10.0.0.3,10.0.0.1-3,10.0.0.3") == [
        "10.0.0.3",
        "10.0.0.1",
        "10.0.0.2",
    ]


def test_duplicate_lines_in_target_file(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("10.0.0.1\n10.0.0.2\n10.0.0.1\n10.0.0.0/30\n")
    assert parse_targets(str(f)) == ["10.0.0.1", "10.0.0.2"]


def test_different_ports_are_distinct():
    assert parse_targets("10.0.0.1:502,10.0.0.1:503,10.0.0.1:502") == [
        "10.0.0.1:502",
        "10.0.0.1:503",
    ]
