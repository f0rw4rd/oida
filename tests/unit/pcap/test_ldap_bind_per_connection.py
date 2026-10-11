"""LDAP bind results pair with the bind on the same connection.

Message IDs restart at 1 on every connection, and the bind tracker was keyed
by (client, server, messageID) only, so the second connection's bind
overwrote the first and both results landed on it. Fixture (tshark): binds
cn=u1 from 10.0.0.5:40001 and cn=u2 from :40002, both messageID 1; the
server answers 40001 with resultCode 49 (invalidCredentials) and 40002 with 0.
"""

from oida.pcap.ldap import LDAPPassiveListener

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PCAP = FIXTURES_ROOT / "ldap" / "oida_ldap_binds_two_connections.pcap"


@requires_pyshark
def test_bind_results_stay_on_their_connection():
    import pyshark

    _skip_unless_exists(PCAP)
    listener = LDAPPassiveListener(interface="lo", timeout=1)
    cap = pyshark.FileCapture(
        str(PCAP), display_filter=LDAPPassiveListener.DISPLAY_FILTER, use_ek=True
    )
    try:
        for packet in cap:
            listener.process_packet(packet)
    finally:
        cap.close()

    # Was {u1: None, u2: False}.
    assert {c.username: c.success for c in listener.credentials} == {
        "cn=u1,dc=x": False,
        "cn=u2,dc=x": True,
    }
