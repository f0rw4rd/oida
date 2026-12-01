"""Known-answer tests for non-Kerberos credential hash formats.

Each expected line is checked against the authoritative source:
  - hashcat example_hashes wiki (modes 11100 PostgreSQL, 11200 MySQL,
    4800 iSCSI CHAP): https://hashcat.net/wiki/doku.php?id=example_hashes
  - John the Ripper HDAA_README (HTTP Digest, `hdaa`) and vncpcap2john (VNC).

These pin the signature, separators, field order, and any prefix-stripping
that the per-credential ``hashcat_format`` property must perform - the things
the format audit found wrong (PostgreSQL `:`-separated/no-signature, HTTP's
fabricated `$digest-md5$`, VNC mislabeled as hashcat 5600).
"""


# --- PostgreSQL CRAM (MD5) - hashcat mode 11100 ------------------------------
# Canonical: $postgres$postgres*f0784ea5*2091bb7d4725d1ca85e8de6ec349baf6


def _pg_cred(**kw):
    from oida.pcap.pgsql import PostgreSQLCredential

    base = dict(
        username="postgres",
        database="postgres",
        password_or_hash="md52091bb7d4725d1ca85e8de6ec349baf6",
        salt="f0784ea5",
        auth_type="md5",
        server_ip="10.0.0.1",
        client_ip="10.0.0.50",
        success=None,
    )
    base.update(kw)
    return PostgreSQLCredential(**base)


def test_postgres_11100_known_answer():
    h = _pg_cred()
    assert h.hashcat_format == "$postgres$postgres*f0784ea5*2091bb7d4725d1ca85e8de6ec349baf6"


def test_postgres_strips_md5_prefix_and_colon_salt():
    # Wire value carries the "md5" prefix; salt may arrive colon-hex in EK mode.
    h = _pg_cred(password_or_hash="md5" + "ab" * 16, salt="f0:78:4e:a5")
    assert h.hashcat_format == f"$postgres$postgres*f0784ea5*{'ab' * 16}"


def test_postgres_no_salt_yields_empty():
    h = _pg_cred(salt="")
    assert h.hashcat_format == ""


# --- HTTP Digest - John the Ripper `hdaa` ------------------------------------
# Canonical (HDAA_README):
# user:$response$679066476e67b5c7c4e88f04be567f8b$user$myrealm$GET$/$
#   8c12bd8f728afe56d45a0ce846b70e5a$00000001$4b61913cec32e2c9$auth


def _http_cred(**kw):
    from oida.pcap.http import HTTPCredential

    base = dict(
        auth_type="Digest",
        credential_type="hash",
        username="user",
        realm="myrealm",
        method="GET",
        uri="/",
        nonce="8c12bd8f728afe56d45a0ce846b70e5a",
        nc="00000001",
        cnonce="4b61913cec32e2c9",
        qop="auth",
        response="679066476e67b5c7c4e88f04be567f8b",
    )
    base.update(kw)
    return HTTPCredential(**base)


def test_http_digest_hdaa_known_answer():
    expected = (
        "user:$response$679066476e67b5c7c4e88f04be567f8b$user$myrealm$GET$/$"
        "8c12bd8f728afe56d45a0ce846b70e5a$00000001$4b61913cec32e2c9$auth"
    )
    assert _http_cred().hashcat_format == expected


def test_http_digest_no_fabricated_signature():
    line = _http_cred().hashcat_format
    assert "$digest-md5$" not in line
    assert line.startswith("user:$response$")


def test_http_digest_missing_response_yields_empty():
    assert _http_cred(response="").hashcat_format == ""


# --- VNC - John the Ripper `vnc` ---------------------------------------------
# vncpcap2john line body: $vnc$*<challenge>*<response>


def _vnc_cred(**kw):
    from oida.pcap.vnc import VNCCredential

    base = dict(
        challenge="894443629f4a9675809cff5da2e84651",
        response="271d94eb610b5c42588dc53506419e6a",
        server_ip="10.0.0.1",
        client_ip="10.0.0.50",
        server_port=5900,
    )
    base.update(kw)
    return VNCCredential(**base)


def test_vnc_john_known_answer():
    h = _vnc_cred()
    assert h.hashcat_format == (
        "$vnc$*894443629f4a9675809cff5da2e84651*271d94eb610b5c42588dc53506419e6a"
    )


def test_vnc_incomplete_pair_yields_empty():
    assert _vnc_cred(response="").hashcat_format == ""
    assert _vnc_cred(challenge="").hashcat_format == ""


# --- SIP digest - hashcat mode 11400 (14-field layout) -----------------------
# hashcat's own self-test hash (`hashcat --example-hashes -m 11400`, v6.2.6) has
# 14 fields with an empty qop slot for an RFC 2069 digest:
# $sip$*72087*1215344588738747***342210558720*737232616*1215344588738747*
#   8867133055*65600****MD5*e9980869221f9d1182c83b0d5e56a7db
# The 13-field form (qop slot dropped) is rejected: "No hashes loaded".


def _sip_cred(**kw):
    from oida.pcap.sip import SIPDigestCredential

    base = dict(
        username="username",
        realm="asterisk",
        nonce="2b01df0b",
        uri="sip:192.168.100.121",
        response="ad0520061ca07c120d7e8ce696a6df2d",
        qop="",
        nc="",
        cnonce="",
        algorithm="MD5",
        method="REGISTER",
        server_ip="192.168.100.100",
        client_ip="192.168.100.121",
    )
    base.update(kw)
    return SIPDigestCredential(**base)


def test_sip_11400_known_answer_cracks():
    """alice/asterisk, password S3cret, REGISTER sip:example.com, no qop.

    hashcat 6.2.6 -m 11400 recovers S3cret from exactly this line.
    """
    import hashlib

    def md5(text):
        return hashlib.md5(text.encode()).hexdigest()

    nonce, uri = "abc123nonce", "sip:example.com"
    response = md5(f"{md5('alice:asterisk:S3cret')}:{nonce}:{md5(f'REGISTER:{uri}')}")
    assert response == "0c3d4dbc84ab67c80f3137b28bb1e9df"
    cred = _sip_cred(
        username="alice",
        realm="asterisk",
        nonce=nonce,
        uri=uri,
        response=response,
        server_ip="10.0.0.1",
        client_ip="10.0.0.2",
    )
    assert cred.hashcat_format == (
        "$sip$*10.0.0.1*10.0.0.2*alice*asterisk*REGISTER*sip*example.com"
        "**abc123nonce****MD5*0c3d4dbc84ab67c80f3137b28bb1e9df"
    )


def test_sip_always_14_fields():
    # The qop slot is present (empty) for RFC 2069 digests too.
    noqop = _sip_cred().hashcat_format[len("$sip$*") :]
    assert noqop.count("*") == 13
    withqop = _sip_cred(qop="auth", nc="00000001", cnonce="deadbeef").hashcat_format[
        len("$sip$*") :
    ]
    assert withqop.count("*") == 13


def test_sip_qop_auth_fields_present():
    h = _sip_cred(qop="auth", nc="00000001", cnonce="deadbeef").hashcat_format
    # qop/nc/cnonce land in their dedicated slots (tokens 10/11/12).
    assert "*deadbeef*00000001*auth*MD5*" in h


def test_sip_missing_response_yields_empty():
    assert _sip_cred(response="").hashcat_format == ""


# --- CRAM-MD5 - hashcat mode 10200 (SMTP/IMAP) -------------------------------
# Canonical (hashcat example_hashes 10200), cracks to "hashcat":
#   $cram_md5$PG5vLXJlcGx5QGhhc2hjYXQubmV0Pg==$dXNlciA0NGVhZmQyMmZlNzY2NzBmNmIyODc5MDgxYTdmNWY3MQ==
CRAM_CHAL = "PG5vLXJlcGx5QGhhc2hjYXQubmV0Pg=="
CRAM_RESP = "dXNlciA0NGVhZmQyMmZlNzY2NzBmNmIyODc5MDgxYTdmNWY3MQ=="
CRAM_EXPECT = f"$cram_md5${CRAM_CHAL}${CRAM_RESP}"


def test_imap_cram_md5_10200_known_answer():
    from oida.pcap.imap import IMAPCredential

    c = IMAPCredential(
        auth_method="CRAM-MD5",
        credential_type="hash",
        username="user",
        hash_value=CRAM_RESP,
        challenge=CRAM_CHAL,
    )
    assert c.hashcat_format == CRAM_EXPECT


def test_smtp_cram_md5_10200_known_answer():
    from oida.pcap.smtp import SMTPCredential

    c = SMTPCredential(
        auth_method="CRAM-MD5",
        credential_type="hash",
        username="user",
        hash_value=CRAM_RESP,
        challenge=CRAM_CHAL,
    )
    assert c.hashcat_format == CRAM_EXPECT


def test_cram_md5_plaintext_yields_empty():
    from oida.pcap.imap import IMAPCredential

    c = IMAPCredential(auth_method="LOGIN", credential_type="plaintext", username="u", password="p")
    assert c.hashcat_format == ""


# --- iSCSI CHAP - hashcat mode 4800 ------------------------------------------
# Canonical (hashcat example_hashes 4800): hash:challenge:id


def test_iscsi_chap_4800_known_answer():
    from oida.pcap.iscsi import ISCSICredential

    c = ISCSICredential(
        username="iscsiuser",
        response="afd09efdd6f8ca9f18ec77c5869788c3",
        challenge="01020304050607080910111213141516",
        chap_id="01",
        server_ip="10.0.0.1",
        client_ip="10.0.0.2",
    )
    assert c.hashcat_format == (
        "afd09efdd6f8ca9f18ec77c5869788c3:01020304050607080910111213141516:01"
    )


# --- VRRP / BFD - no cracking format exists; must NOT present a deliverable hash


def test_vrrp_md5_is_not_a_crackable_hash():
    from oida.pcap.vrrp import VRRPCredential

    c = VRRPCredential(
        auth_type=254,
        auth_type_name="MD5",
        auth_string="VRID1@10.0.0.1",
        credential_type="hash",
        md5_hash="deadbeef" * 4,
    )
    # The digest stays available for forensics, but no crackable line is offered.
    assert c.hash_value == "deadbeef" * 4
    assert c.hashcat_format == ""


def test_bfd_keyed_digest_is_not_a_crackable_hash():
    from oida.pcap.bfd import BFDCredential

    c = BFDCredential(
        auth_type=2,
        auth_type_name="Keyed MD5",
        credential_type="hash",
        password="deadbeef" * 4,
    )
    assert c.hashcat_format == ""


# --- RADIUS MS-CHAPv2 - hashcat mode 5500 (NetNTLMv1) -------------------------
# Built from password "Passw0rd" (NT hash + DES per RFC 2759 s8.5); hashcat
# 6.2.6 -m 5500 cracks both lines below to Passw0rd. The ChallengeHash
# (RFC 2759 s8.2) covers only the bare user name, never a DOMAIN\ prefix.
_MSCHAP_PEER = "101112131415161718191a1b1c1d1e1f"
_MSCHAP_AUTH = "303132333435363738393a3b3c3d3e3f"
_MSCHAP_NT = "f3f1b2985f52b0c694afe3350efe425a2e819c9fed0705d4"
_MSCHAP_CHAL = "08dfdd789cf3ea1a"


def _radius_mschap_cred(username):
    from oida.pcap.radius import RADIUSCredential

    return RADIUSCredential(
        username=username,
        realm="",
        nas_identifier="",
        nas_ip="",
        calling_station="",
        service_type="",
        authenticator="",
        encrypted_password="",
        client_ip="10.0.0.2",
        server_ip="10.0.0.1",
        mschap_challenge=_MSCHAP_AUTH,
        mschap2_response="0100" + _MSCHAP_PEER + "00" * 8 + _MSCHAP_NT,
    )


def test_radius_mschapv2_5500_bare_user_known_answer():
    line = _radius_mschap_cred("msuser").hashcat_format
    assert line == f"msuser::::{_MSCHAP_NT}:{_MSCHAP_CHAL}"


def test_radius_mschapv2_5500_domain_stripped_from_challenge_hash():
    line = _radius_mschap_cred("CORP\\msuser").hashcat_format
    assert line == f"msuser::CORP::{_MSCHAP_NT}:{_MSCHAP_CHAL}"


# --- Kerberos - known answers from hashcat's own example hashes --------------
# Every vector below is a line hashcat 6.2.6 cracks to "hashcat" (its
# --example-hashes entry per mode). The wire cipher is rebuilt from it in the
# order the KDC sends it (RFC 4757: HMAC(16) || edata; RFC 3962: edata ||
# HMAC-96(12)); OIDA must reassemble exactly hashcat's field layout.
_KRB_7500 = (
    "$krb5pa$23$user$realm$salt$5cbb0c882a2b26956e81644edbdb746326f4f5f0e94"
    "7144fb3095dffe4b4b03e854fc1d631323632303636373330383333353630"
)
_KRB_18200 = (
    "$krb5asrep$23$user@domain.com:3e156ada591263b8aab0965f5aebd837$007497c"
    "b51b6c8116d6407a782ea0e1c5402b17db7afa6b05a6d30ed164a9933c754d720e279c"
    "6c573679bd27128fe77e5fea1f72334c1193c8ff0b370fadc6368bf2d49bbfdba4c5dc"
    "cab95e8c8ebfdc75f438a0797dbfb2f8a1a5f4c423f9bfc1fea483342a11bd56a216f4"
    "d5158ccc4b224b52894fadfba3957dfe4b6b8f5f9f9fe422811a314768673e0c924340"
    "b8ccb84775ce9defaa3baa0910b676ad0036d13032b0dd94e3b13903cc738a7b6d00b0"
    "b3c210d1f972a6c7cae9bd3c959acf7565be528fc179118f28c679f6deeee1456f0781"
    "eb8154e18e49cb27b64bf74cd7112a0ebae2102ac"
)
_KRB_13100 = (
    "$krb5tgs$23$*user$realm$test/spn*$b548e10f5694ae018d7ad63c257af7dc$35e"
    "8e45658860bc31a859b41a08989265f4ef8afd75652ab4d7a30ef151bf6350d879ae18"
    "9a8cb769e01fa573c6315232b37e4bcad9105520640a781e5fd85c09615e78267e494f"
    "433f067cc6958200a82f70627ce0eebc2ac445729c2a8a0255dc3ede2c4973d2d93ac8"
    "c1a56b26444df300cb93045d05ff2326affaa3ae97f5cd866c14b78a459f0933a550e0"
    "b6507bf8af27c2391ef69fbdd649dd059a4b9ae2440edd96c82479645ccdb06bae0eea"
    "d3b7f639178a90cf24d9a"
)
_KRB_19600 = (
    "$krb5tgs$17$srv_http$synacktiv.local$849e31b3db1c1f203fa20b85$948690f5"
    "875125348286ad3346d27b43eaabc71896b620c16de7ddcdbd561628c650c508856a3f"
    "574261948b6db4b48332d30536e978046a423ad4368f9a69b4dc4642dab4e0d475d829"
    "9be718fd6f98ac85a771b457b2453e78c9411dfce572b19660fe7a5a8246d9b2a91ea2"
    "f14d1986ea0a77ecf9b8330bc8fd9ab540bcf46b74c5aa7005cfccd89ec05f66aeab30"
    "c6b2bf8595cf6c9a1b68ad885258850c4b1dd9265f270fb2af52fd76c16246df51ea67"
    "efc58a65c345686c84e43642febe908a"
)
_KRB_19700 = (
    "$krb5tgs$18$srv_http$synacktiv.local$16ce51f6eba20c8ee534ff8a$57d07b23"
    "643a516834795f0c010da8f549b7e65063e5a367ca9240f9b800adad1734df7e7d5dd8"
    "307e785de4f40aacf901df41aa6ce695f8619ec579c1fa57ee93661cf402aeef4e3a42"
    "e7e3477645d52c09dc72feade03512dffe0df517344f673c63532b790c242cc1d50f4b"
    "4b34976cb6e08ab325b3aefb2684262a5ee9faacb14d059754f50553be5bfa5c4c51e8"
    "33ff2b6ac02c6e5d4c4eb193e27d7dde301bd1ddf480e5e282b8c27ef37b136c8f140b"
    "56de105b73adeb1de16232fa1ab5c9f6"
)
_KRB_19800 = (
    "$krb5pa$17$hashcat$HASHCATDOMAIN.COM$a17776abe5383236c58582f515843e029"
    "ecbff43706d177651b7b6cdb2713b17597ddb35b1c9c470c281589fd1d51cca125414d"
    "19e40e333"
)
_KRB_19900 = (
    "$krb5pa$18$hashcat$HASHCATDOMAIN.COM$96c289009b05181bfd32062962740b1b1"
    "ce5f74eb12e0266cde74e81094661addab08c0c1a178882c91a0ed89ae4e0e68d2820b"
    "9cce69770"
)


def _krb(hash_type, etype, username, domain, cipher, service=""):
    from oida.pcap.kerberos import KerberosHash

    return KerberosHash(
        hash_type=hash_type,
        etype=etype,
        username=username,
        domain=domain,
        service_name=service,
        hash_value=cipher,
    )


def test_kerberos_7500_asreq_rc4_known_answer():
    # hashcat 7500; its example salt token is arbitrary, OIDA emits REALM+user.
    cipher = _KRB_7500.split("$")[6]
    got = _krb("AS-REQ", 23, "user", "realm", cipher).hashcat_format
    assert got == _KRB_7500.replace("$salt$", "$realmuser$")


def test_kerberos_18200_asrep_rc4_known_answer():
    checksum, edata = _KRB_18200.split(":")[1].split("$")
    got = _krb("AS-REP", 23, "user", "domain.com", checksum + edata).hashcat_format
    assert got == _KRB_18200


def test_kerberos_13100_tgsrep_rc4_known_answer():
    checksum, edata = _KRB_13100.split("*$")[1].split("$")
    got = _krb("TGS-REP", 23, "user", "realm", checksum + edata, "test/spn").hashcat_format
    assert got == _KRB_13100


def test_kerberos_19600_19700_tgsrep_aes_known_answer():
    for etype, line in ((17, _KRB_19600), (18, _KRB_19700)):
        _, _, _, user, realm, checksum, edata = line.split("$")
        got = _krb("TGS-REP", etype, user, realm, edata + checksum).hashcat_format
        assert got == line


def test_kerberos_19800_19900_asreq_aes_known_answer():
    for etype, line in ((17, _KRB_19800), (18, _KRB_19900)):
        _, _, _, user, realm, cipher = line.split("$")
        got = _krb("AS-REQ", etype, user, realm, cipher).hashcat_format
        assert got == line
