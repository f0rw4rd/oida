#!/usr/bin/env python3
"""Per-Python user-install verification for the CI `install` job (#54).

Builds nothing itself: it takes the already-built wheel, installs it with
pip + extras resolved against PyPI under `--only-binary :all:`, and imports
one representative module per extra. That is the install a user gets - not
the locked dev graph `uv sync --frozen` proves - so it catches exactly what
#52 was: a pinned dep with no wheel for the running interpreter that stayed
green because the affected lane had been carved out.

An extra that is known to lack wheels on some interpreter can be allowlisted
per interpreter in ALLOWLIST so the job stays green, but the allowlist is
self-cleaning: on every run, an allowlisted extra that DOES resolve
wheel-only is a hard failure ("drop the allowlist entry"), because a stale
entry silently drops that extra from coverage - the exact failure mode that
let #52 ship in two tags while CI was green.

Exit codes: 0 = every extra installed+imported (or allowlisted-absent),
1 = a real wheel gap, 2 = a stale allowlist entry.
"""

import importlib
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11 has no stdlib tomllib (CI installs tomli)
    import tomli as tomllib

REPO_ROOT = Path(__file__).resolve().parents[1]

# Extra -> representative module for the import smoke. One per user-facing
# extra that ships binary artifacts; keep in sync with pyproject (the
# contracts in tests/contracts/test_ci_install_job.py assert coverage).
IMPORT_SMOKE = {
    "ads": "pyads",
    "astm": "oida.protocols.astm",
    "bacnet": "BAC0",
    "bacnetsc": "websockets",
    "can": "can",
    "coap": "aiocoap",
    "dicom": "pydicom",
    "discovery": "scapy",
    "dnp3": "opendnp3",
    "ethercat": "pysoem",
    "ethernetip": "pycomm3",
    "fhir": "fhirclient",
    "fuzz": "boofuzz",
    "fins": "oida.protocols.fins",
    "goose": "pyiec61850",
    "hart": "hartip",
    "hl7": "hl7apy",
    "iec104": "c104",
    "iolink": "requests",
    "knx": "xknx",
    "mc": "pymcprotocol",
    "mms": "pyiec61850",
    "modbus": "pymodbus",
    "mtconnect": "requests",
    "mqtt": "paho.mqtt.client",
    "ocpp": "websockets",
    "opcua": "asyncua",
    "pcap": "pyshark",
    "profinet": "profinet",
    "s7": "s7commplus",
    "secs": "secsgem",
    "serial": "serial",
    "snap7": "snap7",
    "snmp": "pysnmp",
    "tase2": "pyiec61850",
}

# Extras that can never install wheel-only on ANY interpreter - excluded
# from the check entirely (see pyproject for the per-extra rationale).
ALWAYS_SKIP = {
    "dtls",  # DTLSSocket is sdist-only by design (compiles C)
    "dev",  # development tooling, not user-facing
    "docs",  # documentation build, not user-facing
    "all",  # meta-extra: re-pulls everything, including dtls
}

# (python minor, extra): the extra has no wheel for this interpreter yet,
# verified against PyPI at allowlist time. Re-checked on every run - the
# moment wheels appear, the job fails with exit 2 until the entry is
# dropped, so an entry cannot go stale the way the ci.yml comment in #54
# did ("drop this once yadnp3 ships a cp314 wheel" - nothing ever did).
ALLOWLIST: dict[int, set[str]] = {
    14: {"iec104"},  # c104 2.2.1: wheels cp37-cp313 only, no cp314
}


def pyproject_extras() -> set[str]:
    with open(REPO_ROOT / "pyproject.toml", "rb") as fh:
        return set(tomllib.load(fh)["project"]["optional-dependencies"])


def check_extras(py_minor: int, extras: set[str], allowlisted: set[str]) -> int:
    """pip install --dry-run each extra separately under wheels-only.

    Dry-runs EVERY candidate extra (allowed + not) so a stale allowlist
    entry is caught, and separately (not one combined) so one failure
    names its extra. Returns (via exit codes): 0 ok, 1 real gap,
    2 stale allowlist entry.
    """
    wheel = sorted((REPO_ROOT / "dist").glob("*.whl"))
    if not wheel:
        print("no wheel in dist/ - run `uv build --wheel` first", file=sys.stderr)
        return 1

    failures = []
    stale = []
    for extra in sorted(extras | allowlisted):
        req = f"{wheel[-1]}[{extra}]"
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--dry-run",
                "--only-binary",
                ":all:",
                "--quiet",
                req,
            ],
            capture_output=True,
            text=True,
            timeout=600,
        )
        resolves = proc.returncode == 0
        if resolves and extra in allowlisted:
            stale.append(extra)
        elif resolves:
            continue
        elif extra in allowlisted:
            print(f"allowlisted-absent (ok for now): {extra}")
        else:
            last = (
                proc.stderr.strip().splitlines()[-1]
                if proc.stderr.strip()
                else proc.stdout.strip().splitlines()[-1]
            )
            failures.append(f"{extra}: {last}")

    if stale:
        print(
            f"STALE ALLOWLIST on py3.{py_minor}: {sorted(stale)} resolve wheel-only "
            f"now; drop them from ALLOWLIST in {Path(__file__).name} so they "
            "rejoin coverage",
            file=sys.stderr,
        )
        return 2
    if failures:
        print(f"wheel gaps on py3.{py_minor}:", file=sys.stderr)
        for f in failures:
            print(f"  {f}", file=sys.stderr)
        return 1
    print(f"py3.{py_minor}: all {len(extras)} extras resolve wheel-only")
    return 0


def import_smoke() -> int:
    failed = []
    for extra, mod in IMPORT_SMOKE.items():
        try:
            importlib.import_module(mod)
        except Exception as exc:  # noqa: BLE001 - report, not raise
            failed.append(f"{extra} -> {mod}: {exc}")
    if failed:
        print("import failures:", file=sys.stderr)
        for f in failed:
            print(f"  {f}", file=sys.stderr)
        return 1
    print(f"all {len(IMPORT_SMOKE)} extra imports ok")
    return 0


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"check", "smoke", "list"}:
        print(f"usage: {sys.argv[0]} check|smoke|list", file=sys.stderr)
        return 2
    if not shutil.which("pip") and importlib.util.find_spec("pip") is None:
        print("pip not importable", file=sys.stderr)
        return 1

    py_minor = sys.version_info[1]
    extras = pyproject_extras() - ALWAYS_SKIP
    allowlisted = ALLOWLIST.get(py_minor, set())
    if not allowlisted <= extras:
        print(
            f"ALLOWLIST references unknown extras: {sorted(allowlisted - extras)}",
            file=sys.stderr,
        )
        return 2
    if sys.argv[1] == "list":
        # comma-separated extras to actually install on this interpreter
        # (everything except the always-skipped and this-python allowlisted)
        print(",".join(sorted(extras - allowlisted)))
        return 0

    if sys.argv[1] == "check":
        return check_extras(py_minor, extras - allowlisted, allowlisted)

    # import smoke runs in the environment the install step created; extras
    # absent from it (allowlisted on this interpreter) cannot be imported.
    global IMPORT_SMOKE
    IMPORT_SMOKE = {e: m for e, m in IMPORT_SMOKE.items() if e not in allowlisted}
    return import_smoke()


if __name__ == "__main__":  # noqa: A001 - standard guard
    sys.exit(main())
