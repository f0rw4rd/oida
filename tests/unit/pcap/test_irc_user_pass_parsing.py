"""IRC USER/PASS decoding (RFC 2812 3.1.1, 3.1.3).

tshark emits one ``irc.request.command_parameter`` occurrence per middle
parameter (pyshark comma-joins them in the scalar view) and the ``:``
argument as ``irc.request.trailer``.  The listener must read occurrences,
not split the joined string.
"""

from oida.pcap.irc import IRCPassiveListener


class _Field:
    def __init__(self, v):
        self._v = v

    def get_default_value(self):
        return self._v


class _Multi(str):
    """Mimics pyshark's LayerFieldsContainer: str view joined, all_fields kept."""

    def __new__(cls, values):
        obj = super().__new__(cls, ",".join(values))
        obj.all_fields = [_Field(v) for v in values]
        return obj


class _Layer:
    def __init__(self, **fields):
        for k, v in fields.items():
            setattr(self, k, v)


class _Packet:
    def __init__(self, command, params, trailer=None):
        fields = {"request_command": command}
        if params:
            fields["request_command_parameter"] = _Multi(params)
        if trailer is not None:
            fields["request_trailer"] = trailer
        self.irc = _Layer(**fields)
        self.ip = _Layer(src="10.0.0.5", dst="10.0.0.9")
        self.tcp = _Layer(srcport="51000", dstport="6667", stream="0")
        self.eth = _Layer(src="00:11:22:33:44:55", dst="00:aa:bb:cc:dd:ee")
        self.transport_layer = "TCP"
        self.highest_layer = "IRC"

    def __contains__(self, item):
        return hasattr(self, str(item).lower())


def _run(*packets):
    listener = IRCPassiveListener(interface="lo", timeout=1)
    for p in packets:
        listener.process_packet(p)
    return listener


def _by_type(listener, t):
    return [c for c in listener.credentials if c.credential_type == t]


def test_user_username_and_realname_from_occurrences_and_trailer():
    lst = _run(_Packet("USER", ["testuser", "0", "*"], "Test User"))
    (cred,) = _by_type(lst, "user")
    assert cred.username == "testuser"
    assert cred.realname == "Test User"


def test_user_scalar_view_with_trailer_still_correct():
    pkt = _Packet("USER", None, "Test User")
    pkt.irc.request_command_parameter = "testuser,0,*"
    (cred,) = _by_type(_run(pkt), "user")
    assert (cred.username, cred.realname) == ("testuser", "Test User")


def test_pass_trailer_form():
    (cred,) = _by_type(_run(_Packet("PASS", None, "secret")), "plaintext")
    assert cred.value == "secret"


def test_pass_with_comma_is_not_split():
    (cred,) = _by_type(_run(_Packet("PASS", ["pa,ss,word"])), "plaintext")
    assert cred.value == "pa,ss,word"
