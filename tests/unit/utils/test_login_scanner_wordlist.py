"""Regression tests for login_scanner wordlist reading.

``_load_file_lines`` read wordlists in text mode. On the first non-UTF-8 byte
it raised UnicodeDecodeError; the caller's handler caught it, but iteration
had already stopped, so every entry after the offending line was silently
dropped from the brute-force (with a "0 errors" appearance).
"""

from oida.utils.login_scanner import _load_file_lines


def test_non_utf8_wordlist_is_read_completely(tmp_path):
    wordlist = tmp_path / "passwords.txt"
    wordlist.write_bytes(b"first\npa\xdfsword\nlast\n")

    lines = _load_file_lines(str(wordlist))

    # Every line survives; the undecodable one round-trips via latin-1.
    assert len(lines) == 3
    assert lines[0] == "first"
    assert lines[2] == "last"
    assert lines[1].encode("latin-1") == b"pa\xdfsword"


def test_lines_are_literal_except_terminator_and_empty_lines(tmp_path):
    wordlist = tmp_path / "passwords.txt"
    wordlist.write_bytes(b"#1234\n\n  padded  \r\n# not a comment\nsecret")

    assert _load_file_lines(str(wordlist)) == ["#1234", "  padded  ", "# not a comment", "secret"]


def test_bundled_files_can_opt_into_comments(tmp_path):
    wordlist = tmp_path / "bundled.txt"
    wordlist.write_bytes(b"# header\nANY\n#x\nPACS\n")

    assert _load_file_lines(str(wordlist), comments=True) == ["ANY", "PACS"]


def test_load_passwords_file_source_is_literal(tmp_path):
    from oida.utils.login_scanner import load_passwords

    wordlist = tmp_path / "passwords.txt"
    wordlist.write_bytes(b"#1234\n  x  \na,b\n")

    assert load_passwords(f"file:{wordlist}") == ["#1234", "  x  ", "a,b"]


def test_load_passwords_inline_list_splits_on_comma():
    from oida.utils.login_scanner import load_passwords

    # A password containing ',' must come from a file: inline lists split.
    assert load_passwords("a, b,,c") == ["a", "b", "c"]


def test_missing_file_is_logged_not_raised(tmp_path):
    assert _load_file_lines(str(tmp_path / "nope.txt")) == []
