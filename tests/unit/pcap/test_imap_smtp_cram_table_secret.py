"""The unified credential table must show the CRAM-MD5 hash material.

``credentials_summary`` (IMAP/SMTP) emitted ``hash``/``challenge`` while
``PySharkListenerBase._collect_credentials`` reads password / secret /
hash_value, so the table's secret column was empty for CRAM-MD5 rows.
"""

import pytest

from oida.pcap.imap import IMAPCredential, IMAPPassiveListener
from oida.pcap.smtp import SMTPCredential, SMTPPassiveListener

pytestmark = [pytest.mark.unit]

CHALLENGE = "PDE4OTYuNjk3MTcwOTUyQHBvc3RvZmZpY2UucmVzdG9uLm1jaS5uZXQ+"
RESPONSE = "dGltIGI5MTNhNjAyYzdlZGE3YTQ5NWI0ZTZlNzMzNGQzODkw"
HASHCAT = f"$cram_md5${CHALLENGE}${RESPONSE}"


@pytest.mark.parametrize(
    "listener_cls, cred_cls",
    [(IMAPPassiveListener, IMAPCredential), (SMTPPassiveListener, SMTPCredential)],
)
def test_cram_md5_row_has_secret(listener_cls, cred_cls):
    listener = listener_cls(interface="lo", timeout=1)
    listener.credentials.append(
        cred_cls(
            auth_method="CRAM-MD5",
            credential_type="hash",
            username="tim",
            hash_value=RESPONSE,
            challenge=CHALLENGE,
            server_ip="10.0.0.1",
            server_port=143,
            client_ip="10.0.0.2",
        )
    )
    rows = listener._collect_credentials()
    assert len(rows) == 1
    assert rows[0][2] == "tim"
    assert rows[0][5] == HASHCAT


def test_plaintext_row_unchanged():
    listener = IMAPPassiveListener(interface="lo", timeout=1)
    listener.credentials.append(
        IMAPCredential(
            auth_method="LOGIN",
            credential_type="plaintext",
            username="u",
            password="pw",
            server_ip="10.0.0.1",
            client_ip="10.0.0.2",
        )
    )
    assert listener._collect_credentials()[0][5] == "pw"
