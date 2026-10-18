"""Raw/L2 fuzzers put their frames on a real wire (no root, no docker).

The raw-Ethernet fuzzers never sent a single frame until 87453e93: they used
an IP_HDRINCL socket and every send failed with EINVAL. Nothing caught it
because these fuzzers were skipped wherever root was needed
(test_fuzzer_execution.SKIP_PROTOCOLS) and the unit tests mock the socket.

This test removes the root requirement instead of skipping: it runs the
shipped connection inside an unprivileged user + network namespace
(``unshare -rn``), where CAP_NET_RAW is granted over a private loopback.
For each fuzzer it opens the exact connection object the fuzzer hands
boofuzz, sends every rendered request through it, and sniffs ``lo`` with
AF_PACKET to prove the bytes arrived with the expected EtherType.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import textwrap

import pytest

pytestmark = pytest.mark.core

# (fuzzer key, protocol options, EtherType the sniffer must see)
CASES = [
    ("goose", {}, 0x88B8),
    ("profinet", {}, 0x8892),
    ("ethercat", {}, 0x88A4),
    ("pppoe", {}, None),  # discovery 0x8863 + session 0x8864
    ("ipv4", {"include_ethernet": True}, 0x0800),
    ("ipv4", {"include_ethernet": False}, 0x0800),  # IP_HDRINCL; lo adds the L2 header
    ("icmpv6", {"include_ethernet": True}, 0x86DD),
]

CHILD = textwrap.dedent(
    """
    import json, logging, socket, subprocess, sys
    logging.disable(logging.CRITICAL)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    from oida.fuzz.core.config import FuzzerConfig, ProtocolType
    from oida.fuzz.core.connections import MockConnectionFactory
    from oida.fuzz.core.connections.tcp import RealConnectionFactory
    from oida.fuzz.protocols import PROTOCOL_FUZZERS

    key, options = sys.argv[1], json.loads(sys.argv[2])
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=0,
                       protocol_type=ProtocolType.TCP, enumerate=False)
    cfg.log_session = cfg.console_output = cfg.web_interface = False
    cfg.skip_pre_send_checks = True
    cfg.protocol_options.update({"interface": "lo", **options})
    fuzzer = PROTOCOL_FUZZERS[key](config=cfg, connection_factory=MockConnectionFactory())
    fuzzer.connection_factory = RealConnectionFactory()
    conn = fuzzer._create_socket()

    sniff = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    sniff.bind(("lo", 0))
    sniff.settimeout(0.5)

    root = fuzzer.session.root.name
    payloads = [n.render() for n in fuzzer.session.nodes.values() if n.name != root]
    conn.open()
    errors = []
    for p in payloads:
        try:
            conn.send(p)
        except Exception as e:
            errors.append(f"{p[:4].hex()}: {getattr(e, 'socket_errmsg', None) or e}")
    conn.close()

    ethertypes = []
    while True:
        try:
            frame = sniff.recv(65535)
        except (TimeoutError, socket.timeout):
            break
        if len(frame) >= 14:
            ethertypes.append(int.from_bytes(frame[12:14], "big"))
    print(json.dumps({
        "requests": len(payloads),
        "sent": conn.effectiveness["sent"],
        "send_errors": conn.effectiveness["send_errors"],
        "errors": errors[:3],
        "ethertypes": ethertypes,
    }))
    """
)


def _netns_available() -> bool:
    if not sys.platform.startswith("linux") or not shutil.which("unshare"):
        return False
    probe = subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=10, check=False)
    return probe.returncode == 0


@pytest.fixture(scope="module")
def netns():
    if not _netns_available():
        pytest.skip("unprivileged user+net namespaces unavailable (unshare -rn)")


@pytest.mark.parametrize(
    ("key", "options", "ethertype"),
    CASES,
    ids=[f"{k}-{json.dumps(o, sort_keys=True)}" for k, o, _ in CASES],
)
def test_every_request_reaches_the_wire(netns, key, options, ethertype):
    env = dict(os.environ)
    src = os.path.join(os.path.dirname(__file__), "..", "..", "..", "src")
    env["PYTHONPATH"] = os.path.abspath(src) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        ["unshare", "-rn", sys.executable, "-c", CHILD, key, json.dumps(options)],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    result = json.loads(proc.stdout.strip().splitlines()[-1])

    assert result["send_errors"] == 0, result["errors"]
    assert result["sent"] == result["requests"] > 0
    seen = result["ethertypes"]
    if ethertype is None:
        assert {0x8863, 0x8864} <= set(seen), [hex(t) for t in seen]
    else:
        assert seen.count(ethertype) >= result["requests"], [hex(t) for t in seen]
