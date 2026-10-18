"""ICMP/ICMPv6 checksum and hop limit on a real (netns) wire.

Pins the kernel behaviour the raw fuzzers depend on: IPPROTO_ICMP raw sockets
do NOT fill the checksum, IPPROTO_ICMPV6 raw sockets always rewrite it, and
RawSocketConnection applies the ICMPv6 hop limit (255 for NDP).
"""

import json
import os
import shutil
import subprocess
import sys
import textwrap

import pytest

pytestmark = pytest.mark.core

CHILD = textwrap.dedent(
    """
    import json, socket, subprocess
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    from oida.fuzz.core.connections.raw_socket import RawSocketConnection
    sn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sn.bind(("lo", 0)); sn.settimeout(0.3)
    def drain():
        out = []
        while True:
            try: out.append(sn.recv(65535))
            except Exception: return out
    c4 = RawSocketConnection("127.0.0.1", protocol="icmp"); c4.open()
    c4.send(bytes([8, 0, 0xDE, 0xAD, 0, 1, 0, 1]) + b"abcd"); c4.close()
    v4 = [f[36:38].hex() for f in drain() if f[12:14] == b"\\x08\\x00" and f[23] == 1 and f[34] == 8]
    c6 = RawSocketConnection("::1", protocol="icmpv6", hop_limit=255); c6.open()
    c6.send(bytes([128, 0, 0xDE, 0xAD, 0, 1, 0, 1]) + b"abcd"); c6.close()
    v6 = [(f[56:58].hex(), f[21]) for f in drain()
          if f[12:14] == b"\\x86\\xdd" and f[20] == 58 and f[54] == 128]
    print(json.dumps({"v4": v4, "v6": v6}))
    """
)


def _netns_available() -> bool:
    if not sys.platform.startswith("linux") or not shutil.which("unshare"):
        return False
    probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=10, check=False)
    return probe.returncode == 0


def test_icmp_checksum_not_filled_icmpv6_rewritten_and_hop_limit():
    if not _netns_available():
        pytest.skip("unprivileged user+net namespaces unavailable (unshare -rn)")
    env = dict(os.environ)
    src = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        ["unshare", "-rn", sys.executable, "-c", CHILD],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    res = json.loads(proc.stdout.strip().splitlines()[-1])
    assert res["v4"] and set(res["v4"]) == {"dead"}  # kernel leaves ICMPv4 checksum alone
    assert res["v6"]
    for csum, hlim in res["v6"]:
        assert csum != "dead"  # kernel overwrote the ICMPv6 checksum
        assert hlim == 255
