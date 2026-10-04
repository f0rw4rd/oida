#!/usr/bin/env python3
"""Regenerate the shipped compose copies in src/oida/mocks/compose/.

Copies docker/mocks/compose{,.cve}.yml and rewrites bind-mount volume
sources to the package-relative assets/ tree. Build contexts stay
repo-relative - the shipped copies only need `up` from prebuilt images,
never `build`. Run after editing docker/mocks/compose.yml; the drift
contract test (tests/contracts/test_mocks_packaging.py) fails if the
copies go stale.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "docker" / "mocks"
DST = ROOT / "src" / "oida" / "mocks" / "compose"

# Volume source prefixes that exist in the packaged assets/ tree.
REWRITE = (
    "./certs/",
    "./services/dicom/mock/orthanc.json",
    "./services/dnp3/mock/certs",
    "./services/fhir/hapi/",
    "./services/hl7/mock/mirth/channels",
    "./services/http2/certs",
    "./services/knx/",
    "./services/mqtt/certs",
    "./services/mqtt/wordlists",
    "./services/ocpp/steve/initdb",
)


def rewrite_line(line: str) -> str | None:
    """Return the rewritten line, or None to keep the original."""
    m = re.match(r"^(\s*-\s+)\./(.+?)(:.*)?\s*$", line)
    if not m:
        return None
    prefix, src, colon = m.groups()
    old = f"./{src}"
    # Writable log dir: repo-relative in the checkout, env-interpolated in the
    # shipped copy (site-packages may be read-only; the manager exports
    # OIDA_MOCKS_LOG_DIR pointing at the user state dir).
    if old == "./logs/http2":
        return f"{prefix}${{OIDA_MOCKS_LOG_DIR:-./logs/http2}}{colon or ''}\n"
    for k in REWRITE:
        if old == k.rstrip("/") or old.startswith(k):
            return f"{prefix}./assets/{old.removeprefix('./')}{colon or ''}\n"
    return None


def rewrite(text: str) -> tuple[str, int]:
    out = []
    count = 0
    for line in text.splitlines(keepends=True):
        new = rewrite_line(line)
        if new is not None:
            count += 1
            out.append(new)
        else:
            out.append(line)
    return "".join(out), count


def main() -> int:
    DST.mkdir(parents=True, exist_ok=True)
    total = 0
    for name in ("compose.yml", "compose.cve.yml"):
        text = (SRC / name).read_text()
        new, count = rewrite(text)
        (DST / name).write_text(new)
        print(f"{name}: rewrote {count} volume-source lines")
        total += count
    return 0 if total else 1


if __name__ == "__main__":
    sys.exit(main())
