"""IMAP LOGIN arguments are RFC 3501 astrings, not whitespace-split tokens.

astring = atom / quoted string (``\\"`` and ``\\\\`` escapes) / literal
(``{n}`` CRLF then n octets).
"""

import os
import shutil

import pytest

from oida.pcap.imap import IMAPPassiveListener, _unquote_field, parse_login_args
from tests.service_gate import require_service

pytestmark = [pytest.mark.unit]


@pytest.mark.parametrize(
    "args, expected",
    [
        ('"user" "pa ss"\r\n', ("user", "pa ss")),
        ('user "pa\\"ss"\r\n', ("user", 'pa"ss')),
        ('"u\\\\x" "p"\r\n', ("u\\x", "p")),
        ("user pass\r\n", ("user", "pass")),
        # quotes belong to an unquoted atom's value, they are not stripped
        ("user 'pass'\r\n", ("user", "'pass'")),
        ("user pa'ss\r\n", ("user", "pa'ss")),
        ("{4}\r\nuser {4}\r\npass\r\n", ("user", "pass")),
        ("{4+}\r\nuser {4+}\r\npass\r\n", ("user", "pass")),
        # synchronising literal: server's continuation sits between the parts
        ('user {6}\r\n+ Ready\r\np ss"w\r\n', ("user", 'p ss"w')),
        ('{4}\r\nuser "a b"\r\n', ("user", "a b")),
    ],
)
def test_parse_login_args(args, expected):
    got = parse_login_args(args)
    assert got is not None
    assert got[:2] == expected


@pytest.mark.parametrize(
    "args",
    [
        "user {6}\r\n",  # octets not captured
        "user {6}\r\nabc",  # truncated literal
        'user "unterminated\r\n',
        "user\r\n",
        "",
    ],
)
def test_parse_login_args_incomplete_is_none(args):
    assert parse_login_args(args) is None


def test_unquote_field():
    assert _unquote_field('"user"') == "user"
    assert _unquote_field('"pa\\"ss"') == 'pa"ss'
    assert _unquote_field("'x'") == "'x'"
    assert _unquote_field('"') == '"'
    assert _unquote_field('abc"') == 'abc"'


class _Layer:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _Pkt:
    def __init__(self, src, dst, sport, dport, imap):
        self.ip = _Layer(src=src, dst=dst)
        self.tcp = _Layer(srcport=sport, dstport=dport, stream="0")
        self.imap = imap


C, S = "10.0.0.20", "10.0.0.10"


def _feed(listener, *texts):
    """texts: ('c'|'s', raw line text) in wire order."""
    for who, text in texts:
        if who == "c":
            pkt = _Pkt(C, S, 50000, 143, _Layer(line=text))
        else:
            pkt = _Pkt(S, C, 143, 50000, _Layer(line=text))
        listener.process_packet(pkt)
    return [(c.username, c.password) for c in listener.credentials]


def test_login_quoted_password_with_space_buffer_path():
    lst = IMAPPassiveListener(interface="lo", timeout=1)
    got = _feed(lst, ("c", 'a1 LOGIN "user" "pa ss"\r\n'), ("s", "a1 OK LOGIN completed\r\n"))
    assert got == [("user", "pa ss")]


def test_login_escaped_quote_in_password():
    lst = IMAPPassiveListener(interface="lo", timeout=1)
    got = _feed(lst, ("c", 'a1 LOGIN user "pa\\"ss"\r\n'), ("s", "a1 OK done\r\n"))
    assert got == [("user", 'pa"ss')]


def test_login_field_path_uses_line_not_tshark_fields():
    lst = IMAPPassiveListener(interface="lo", timeout=1)
    pkt = _Pkt(
        C,
        S,
        50000,
        143,
        _Layer(
            line='a1 LOGIN "user" "pa ss"\r\n',
            request='a1 LOGIN "user" "pa ss"',
            request_command="LOGIN",
            request_tag="a1",
            request_username='"user"',
            request_password="pa",  # what a whitespace-splitting dissector yields
        ),
    )
    lst.process_packet(pkt)
    assert [(c.username, c.password) for c in lst.credentials] == [("user", "pa ss")]


def test_login_field_fallback_keeps_unquoted_edge_quotes():
    lst = IMAPPassiveListener(interface="lo", timeout=1)
    pkt = _Pkt(
        C,
        S,
        50000,
        143,
        _Layer(request_command="LOGIN", request_username="'bob", request_password="x'"),
    )
    lst.process_packet(pkt)
    assert [(c.username, c.password) for c in lst.credentials] == [("'bob", "x'")]


def test_login_literal_marker_never_recorded():
    lst = IMAPPassiveListener(interface="lo", timeout=1)
    pkt = _Pkt(
        C,
        S,
        50000,
        143,
        _Layer(
            line="a1 LOGIN user {6}\r\n",
            request_command="LOGIN",
            request_username="user",
            request_password="{6}",
        ),
    )
    lst.process_packet(pkt)
    assert lst.credentials == []


def test_login_literal_octets_in_following_packets():
    lst = IMAPPassiveListener(interface="lo", timeout=1)
    got = _feed(
        lst,
        ("c", "a1 LOGIN user {6}\r\n"),
        ("s", "+ Ready for literal data\r\n"),
        ("c", "pa ss!\r\n"),
        ("s", "a1 OK LOGIN completed\r\n"),
    )
    assert got == [("user", "pa ss!")]


def test_login_literal_without_octets_skipped():
    lst = IMAPPassiveListener(interface="lo", timeout=1)
    got = _feed(lst, ("c", "a1 LOGIN user {6}\r\n"), ("s", "a1 NO rejected\r\n"))
    assert got == []


def test_failed_login_not_recorded():
    lst = IMAPPassiveListener(interface="lo", timeout=1)
    got = _feed(lst, ("c", "a1 LOGIN user pw\r\n"), ("s", "a1 NO bad credentials\r\n"))
    assert got == []


try:
    import pyshark

    _HAVE_TSHARK = bool(shutil.which("tshark"))
except Exception:
    _HAVE_TSHARK = False


def test_login_fixture_quotes_stripped():
    """tshark keeps the quotes on imap.request.username of this capture."""
    if not _HAVE_TSHARK:
        require_service("pyshark/tshark not available")
    tests_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    path = os.path.join(tests_dir, "fixtures", "pcap", "imap", "bruteshark_imap_login.pcap")
    cap = pyshark.FileCapture(input_file=path, display_filter="imap", use_ek=True)
    packets = list(cap)
    cap.close()
    lst = IMAPPassiveListener(interface="lo", timeout=1)
    for p in packets:
        lst.process_packet(p)
    assert [(c.username, c.password) for c in lst.credentials] == [("neulingern", "XXXXXX")]
