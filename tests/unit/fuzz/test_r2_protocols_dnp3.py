"""Round-2 regression tests for the DNP3 fuzzer request framing."""

import pytest
from boofuzz import Session
from boofuzz.mutation_context import MutationContext
from crc import Calculator, Crc16

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.dnp3 import DNP3Fuzzer

CRC = Calculator(Crc16.DNP)


class _Conn:
    def create_connection(self, *a, **k):
        return None


@pytest.fixture(scope="module")
def reqs():
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=20000, session_filename="x")
    found = {}
    orig = Session.connect

    def conn(self, *a, **k):
        for x in a:
            if hasattr(x, "mutations"):
                found[x.name] = x

    Session.connect = conn
    try:
        f = DNP3Fuzzer(config=cfg, connection_factory=_Conn())
        f._guard_empty_session = lambda *a, **k: None
        f.enable_write = True
        f.enable_control = True
        f.enable_file = True
        f.enable_auth = True
        f._define_protocol()
    finally:
        Session.connect = orig
    return found


def _render(req, muts=None):
    if muts is None:
        return req.render()
    ctx = MutationContext(message_path=[], mutations={m.qualified_name: m for m in muts})
    return req.render(mutation_context=ctx)


def _dechunk(body):
    """Strip the link-layer CRC that _DNP3UserData inserts every 16 octets."""
    out = bytearray()
    for i in range(0, len(body), 18):
        out += body[i : i + 18][:-2]
    return bytes(out)


def _user_bytes(frame):
    return len(_dechunk(frame[10:]))


def _group_mutations(req, group_name):
    for muts in req.get_mutations():
        if all(m.qualified_name.rsplit(".", 1)[-1] == group_name for m in muts):
            yield muts


@pytest.mark.parametrize(
    "name,group",
    [
        ("DNP3_Object_Group_Boundary", "Object_Group_Boundary"),
        ("DNP3_Qualifier_Boundary", "Qualifier_Boundary"),
        ("DNP3_Object_Count_Overflow", "Qualifier_Count_Attack"),
    ],
)
def test_length_matches_user_data(reqs, name, group):
    req = reqs[name]
    frame = _render(req)
    assert frame[2] - 5 == _user_bytes(frame)
    n = 0
    for muts in _group_mutations(req, group):
        frame = _render(req, muts)
        n += 1
        assert frame[2] - 5 == _user_bytes(frame)
    assert n > 0


def _hdr_crc_ok(frame, covers_start_bytes=True):
    header = frame[:8] if covers_start_bytes else frame[2:8]
    return CRC.checksum(header).to_bytes(2, "little") == frame[8:10]


@pytest.mark.parametrize(
    "name,group",
    [
        ("DNP3_Invalid_Start_Bytes", "Invalid_Start"),
        ("DNP3_DL_Bad_CRC", "Header_CRC_BadCRC"),
        ("DNP3_Control_Field_Attack", "Control_Attack"),
        ("DNP3_Transport_Attack", "Transport_Attack"),
        ("DNP3_App_Control_Attack", "App_Control_Attack"),
        ("DNP3_Address_Boundary", "Dest_Addr_Boundary"),
        ("DNP3_Malformed_Addr", "Invalid_Dest"),
    ],
)
def test_group_default_is_valid_frame(reqs, name, group):
    """Non-group mutations must ride on a valid, correctly addressed frame.

    DNP3_Length_Overflow is deliberately excluded: its whole point is a
    Length byte that does not match the body (CVE-2020-10615 pattern), so
    there is no "valid" default to restore there.
    """
    req = reqs[name]
    frame = _render(req)
    assert frame[:2] == b"\x05\x64"
    # DNP3_Invalid_Start_Bytes keeps its (fuzzed) start bytes out of the
    # Checksum's covered block by construction, since they're what's under
    # test; the header CRC there only covers Length/Control/Dest/Src.
    assert _hdr_crc_ok(frame, covers_start_bytes=(name != "DNP3_Invalid_Start_Bytes"))
    assert frame[4:6] == b"\x01\x00"  # configured outstation address
    assert frame[2] - 5 == _user_bytes(frame)


FREE_FORMAT = [
    "DNP3_Get_File_Info",
    "DNP3_Open_File",
    "DNP3_Delete_File",
    "DNP3_File_Path_Traversal",
    "DNP3_Auth_Request",
    "DNP3_Auth_Reply",
    "DNP3_Auth_Aggressive",
    "DNP3_Auth_Key_Status",
    "DNP3_Auth_Key_Change",
    "DNP3_Auth_Error",
]


@pytest.mark.parametrize("name", FREE_FORMAT)
def test_free_format_has_count_byte(reqs, name):
    frame = _render(reqs[name])
    user = _dechunk(frame[10:])
    i = user.index(b"\x5b", 4)
    assert user[i + 1] == 0x01  # object count must be 1
    size = int.from_bytes(user[i + 2 : i + 4], "little")
    assert size > 0
    assert frame[2] - 5 == len(user)


LENGTH_TRACKED = [
    "DNP3_Get_File_Info",
    "DNP3_Open_File",
    "DNP3_Delete_File",
    "DNP3_File_Path_Traversal",
    "DNP3_Auth_Request",
    "DNP3_Auth_Reply",
    "DNP3_Auth_Aggressive",
    "DNP3_Auth_Key_Status",
    "DNP3_Auth_Key_Change",
    "DNP3_Auth_Error",
]


@pytest.mark.parametrize("name", LENGTH_TRACKED)
def test_variable_body_length_matches_default_render(reqs, name):
    """Variable-length bodies must not carry a static, desynced link Length."""
    frame = _render(reqs[name])
    assert frame[2] - 5 == _user_bytes(frame)


def test_path_traversal_length_matches_every_group_value(reqs):
    req = reqs["DNP3_File_Path_Traversal"]
    n = 0
    for muts in _group_mutations(req, "Path_Traversal"):
        frame = _render(req, muts)
        n += 1
        assert frame[2] - 5 == _user_bytes(frame)
    assert n > 1


# The variable-length requests must frame Length with a boofuzz Size (which
# recomputes from the body), not a static Byte. The default-render check above
# passes on the old static-Byte code because the hardcoded user_data_len
# happened to equal the default body; this pins the mechanism so dropping
# dynamic_length=True on any of them fails loudly. File ops already framed
# correctly before the fix and keep their static (but correct) Byte.
DYNAMIC_LENGTH = [
    "DNP3_File_Path_Traversal",
    "DNP3_Auth_Request",
    "DNP3_Auth_Reply",
    "DNP3_Auth_Aggressive",
    "DNP3_Auth_Key_Status",
    "DNP3_Auth_Key_Change",
    "DNP3_Auth_Error",
]


def _find_primitive(node, target_name):
    for child in getattr(node, "stack", []):
        if getattr(child, "name", None) == target_name:
            return child
        found = _find_primitive(child, target_name)
        if found is not None:
            return found
    return None


@pytest.mark.parametrize("name", DYNAMIC_LENGTH)
def test_variable_length_field_is_a_dynamic_size(reqs, name):
    from boofuzz import Size

    fld = _find_primitive(reqs[name], f"Length_{name[len('DNP3_') :]}")
    assert fld is not None, f"no Length field found for {name}"
    assert isinstance(fld, Size)
