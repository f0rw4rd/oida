"""NFSv2 procedures resolve from nfs.procedure_v2 with the RFC 1094 numbering.

The listener only read nfs.procedure_v3 / _v4, so every call on an NFSv2
capture showed as "? UNKNOWN" and no write was counted. Pinned on
wireshark_nfsv2.pcap: tshark (-e rpc.programversion -e rpc.msgtyp
-e nfs.procedure_v2) shows 73 CALLs, all version 2: LOOKUP(4) 34,
GETATTR(1) 18, REMOVE(10) 4, READLINK/WRITE/CREATE/READDIR 2 each and one
each of NULL, SETATTR, READ, RENAME, LINK, SYMLINK, MKDIR, RMDIR, STATFS.
Writes (WRITE 2, CREATE 2, REMOVE 4, SETATTR, RENAME, LINK, MKDIR, RMDIR)
sum to 13.
"""

from collections import Counter

from oida.pcap.nfs import NFSPassiveListener
from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PCAP = FIXTURES_ROOT / "nfs" / "wireshark_nfsv2.pcap"


@requires_pyshark
def test_nfsv2_procedures_are_named(capsys, monkeypatch):
    _skip_unless_exists(PCAP)
    seen = []
    orig = NFSPassiveListener._get_version_and_procedure

    def spy(self, nfs):
        result = orig(self, nfs)
        seen.append(result)
        return result

    monkeypatch.setattr(NFSPassiveListener, "_get_version_and_procedure", spy)
    PcapScanner(str(PCAP), args={"protocols": "nfs"}).run_scan()
    out = capsys.readouterr().out

    assert "UNKNOWN" not in out
    assert "NFS: 146 interactions (73 req, 1 client -> 1 server) - 13 writes" in out
    assert {v for v, _ in seen} == {"v2"}
    # Each procedure appears once as CALL and once as REPLY.
    calls = Counter(name for _, name in seen)
    assert calls == {
        name: 2 * n
        for name, n in {
            "LOOKUP": 34,
            "GETATTR": 18,
            "REMOVE": 4,
            "READLINK": 2,
            "WRITE": 2,
            "CREATE": 2,
            "READDIR": 2,
            "NULL": 1,
            "SETATTR": 1,
            "READ": 1,
            "RENAME": 1,
            "LINK": 1,
            "SYMLINK": 1,
            "MKDIR": 1,
            "RMDIR": 1,
            "STATFS": 1,
        }.items()
    }
