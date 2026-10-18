"""Inner length fields of the EtherNet/IP CIP requests must track mutated fields.

Read_Tag / User_Auth / Cert_Auth used to carry fixed length bytes next to a
mutated string, so most mutations produced broken CPF/CIP framing.
"""

import struct
from itertools import islice

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS

pytestmark = pytest.mark.core

HDR = 24 + 6 + 10  # encap header + interface/timeout/CPF up to the CIP request
MAX_MUTATIONS = 400


def _nodes(**options):
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=0,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.protocol_options = {"enable_auth": True, **options}
    fuzzer = PROTOCOL_FUZZERS["ethernetip"](
        config=config, connection_factory=MockConnectionFactory()
    )
    s = fuzzer.session
    return {n.name: n for n in s.nodes.values() if n.name != s.root.name}


def _mutated(node, field):
    """Yield rendered frames, one per mutation of the named field."""
    for muts in islice(node.get_mutations(), 20000):
        if not muts[0].qualified_name.endswith("." + field):
            continue
        ctx = MutationContext(
            mutations={m.qualified_name: m for m in muts}, message_path=[node.name]
        )
        yield node.render(mutation_context=ctx)


def _frames(name, field):
    node = _nodes()[name]
    out = [node.render()]
    out += list(islice(_mutated(node, field), MAX_MUTATIONS))
    assert len(out) > 50
    return out


def test_read_tag_inner_lengths_track_tag_name():
    bad = []
    for f in _frames("EIP_CIP_Read_Tag", "Tag_Name"):
        cip = f[HDR:]
        path_words, seg, name_len = cip[1], cip[2], cip[3]
        name = cip[4 : 4 + name_len]
        seg_bytes = 2 + name_len
        ok = (
            struct.unpack_from("<H", f, HDR - 2)[0] == len(cip)
            and seg == 0x91
            and path_words == (seg_bytes + 1) // 2
            and len(name) == name_len
            # pad (if odd) then the 2 byte element count
            and len(cip) == 4 + name_len + seg_bytes % 2 + 2
        )
        if not ok:
            bad.append(f)
    assert not bad, f"{len(bad)} inconsistent Read_Tag frames"


def test_user_auth_lengths_track_strings():
    for field, idx in (("CIP_Username", 0), ("CIP_Password", 1)):
        bad = 0
        for f in _frames("EIP_CIP_User_Auth", field):
            cip = f[HDR + 6 :]
            ulen = cip[0]
            rest = cip[1 + ulen :]
            plen = rest[0] if rest else -1
            if len(cip) != 1 + ulen + 1 + plen:
                bad += 1
        assert bad == 0, f"{bad} inconsistent User_Auth frames ({field})"


def test_cert_auth_baseline_and_mutations_consistent():
    node = _nodes()["EIP_CIP_Cert_Auth"]
    base = node.render()
    assert struct.unpack_from("<H", base, HDR + 7)[0] == len(base) - (HDR + 9)
    bad = 0
    for f in _frames("EIP_CIP_Cert_Auth", "Cert_Subject"):
        if struct.unpack_from("<H", f, HDR + 7)[0] != len(f) - (HDR + 9):
            bad += 1
    assert bad == 0, f"{bad} inconsistent Cert_Auth frames"
