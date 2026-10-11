"""PostgreSQL: messages bundled in one TCP segment are processed one by one.

The server's AuthenticationOk usually shares a segment with ParameterStatus,
BackendKeyData and ReadyForQuery. In EK mode that layer is a list, which was
recorded as one bare "Multi-message" row, so the AuthOK was never seen and
every captured credential stayed success=None. Pinned on (tshark):
- credslayer_pgsql.pcap: two MD5 logins (authtype 5), each answered by a
  segment starting with "Authentication request" authtype 0;
- credslayer_pgsql_nopassword.pcap: trust login, AuthOK + 7 messages in one
  segment, no password message.
"""

from oida.pcap.pgsql import PostgreSQLPassiveListener

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

MD5 = FIXTURES_ROOT / "pgsql" / "credslayer_pgsql.pcap"
TRUST = FIXTURES_ROOT / "pgsql" / "credslayer_pgsql_nopassword.pcap"


def _feed(path):
    import pyshark

    _skip_unless_exists(path)
    listener = PostgreSQLPassiveListener(interface="lo", timeout=1)
    cap = pyshark.FileCapture(
        str(path), display_filter=PostgreSQLPassiveListener.DISPLAY_FILTER, use_ek=True
    )
    try:
        for packet in cap:
            listener.process_packet(packet)
    finally:
        cap.close()
    return listener


@requires_pyshark
def test_md5_logins_marked_successful():
    listener = _feed(MD5)
    # Was [None, None].
    assert [c.success for c in listener.credentials] == [True, True]
    assert not [ix for ix in listener.interactions if ix.operation == "Multi-message"]


@requires_pyshark
def test_trust_login_recorded_from_bundled_auth_ok():
    listener = _feed(TRUST)
    # Was no credential at all: the AuthOK never reached the handler.
    assert [(c.username, c.success) for c in listener.credentials] == [("user", True)]
