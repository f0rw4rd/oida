"""RTSP Digest must keep its hash material and emit a crackable line.

RTSP Digest is HTTP Digest (RFC 2617/7616).  hashcat mode 11400 (``$sip$``)
computes MD5(HA1:nonce[:nc:cnonce:qop]:MD5(method:uri)), which is exactly
that.  The known-answer lines below were cracked with hashcat 6.2.6
(``-m 11400``, password ``camera77``) when this test was written.
"""

import base64
import hashlib

from oida.pcap.rtsp import RTSPPassiveListener

USER, REALM, PW = "operator", "IP Camera", "camera77"
METHOD, URI, NONCE = "DESCRIBE", "rtsp://192.168.1.100:554/live/ch1", "abcdef123456"


def _md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def _listener():
    return RTSPPassiveListener(interface="lo", timeout=1)


def _feed(listener, header):
    listener._extract_credentials(
        header, "192.168.1.20", "192.168.1.100", 51000, 554, URI, "t", method=METHOD
    )


def test_digest_without_qop_emits_crackable_line():
    ha1 = _md5(f"{USER}:{REALM}:{PW}")
    resp = _md5(f"{ha1}:{NONCE}:{_md5(f'{METHOD}:{URI}')}")
    lst = _listener()
    _feed(
        lst,
        f'Digest username="{USER}", realm="{REALM}", nonce="{NONCE}", uri="{URI}", '
        f'response="{resp}"',
    )
    assert lst.get_hashcat_hashes() == [
        f"$sip$*192.168.1.100*192.168.1.20*{USER}*{REALM}*{METHOD}*rtsp*"
        f"//192.168.1.100:554/live/ch1**{NONCE}****MD5*{resp}"
    ]


def test_digest_with_qop_keeps_cnonce_nc_and_does_not_confuse_nonce():
    ha1 = _md5(f"{USER}:{REALM}:{PW}")
    nc, cn = "00000001", "0a4f113b"
    resp = _md5(f"{ha1}:{NONCE}:{nc}:{cn}:auth:{_md5(f'{METHOD}:{URI}')}")
    lst = _listener()
    # cnonce deliberately precedes nonce: "nonce=" must not match inside "cnonce=".
    _feed(
        lst,
        f'Digest username="{USER}", realm="{REALM}", cnonce="{cn}", nonce="{NONCE}", '
        f'uri="{URI}", qop=auth, nc={nc}, response="{resp}"',
    )
    (cred,) = lst.credentials
    assert (cred.nonce, cred.cnonce, cred.nc, cred.qop) == (NONCE, cn, nc, "auth")
    assert lst.get_hashcat_hashes()[0].endswith(f"**{NONCE}*{cn}*{nc}*auth*MD5*{resp}")
    assert lst.get_hashes_summary()[0]["hashcat_format"] == lst.get_hashcat_hashes()[0]


def test_non_md5_digest_is_not_emitted_as_md5():
    lst = _listener()
    _feed(
        lst,
        f'Digest username="{USER}", realm="{REALM}", nonce="{NONCE}", uri="{URI}", '
        'algorithm=SHA-256, response="ab"',
    )
    assert lst.get_hashcat_hashes() == []


def test_later_different_basic_password_is_not_dropped():
    lst = _listener()
    for pw in ("first", "second"):
        tok = base64.b64encode(f"admin:{pw}".encode()).decode()
        _feed(lst, f"Basic {tok}")
    assert [c.password for c in lst.credentials] == ["first", "second"]


def test_identical_basic_credential_still_deduplicated():
    lst = _listener()
    tok = base64.b64encode(b"admin:same").decode()
    _feed(lst, f"Basic {tok}")
    _feed(lst, f"Basic {tok}")
    assert len(lst.credentials) == 1
