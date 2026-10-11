# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the standalone ``oida`` binary (Linux + Windows, x86_64).

Produces an onedir (run-in-place, no runtime extraction) executable folder
bundling the oida CLI plus every protocol module, shipped as one per-OS archive.
Protocols are imported dynamically by name in
``loader.ProtocolLoader._discover_frozen`` (filesystem scanning is impossible
inside a frozen bundle), so their submodules must be *force-collected* —
PyInstaller's static analysis cannot see dynamic ``importlib.import_module``
calls.

Build:
    pyinstaller oida.spec --clean --noconfirm
Smoke test:
    pytest tests/integration/test_binary_smoke.py -m binary -v
"""

from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_submodules

datas = []
binaries = []
hiddenimports = []

# ── oida itself ──────────────────────────────────────────────────────────────
# Every submodule (so dynamically-imported protocols resolve from the PYZ) plus
# the source tree as on-disk data. include_py_files=True recreates
# ``oida/protocols/**`` under _MEIPASS so the existence check in
# ``ProtocolLoader(Path(__file__).parent / "protocols")`` passes when frozen.
hiddenimports += collect_submodules("oida")
datas += collect_data_files("oida", include_py_files=True)

# ── protocol + fuzzer dependency packages ────────────────────────────────────
# Derived programmatically from oida's own package metadata — the SAME source of
# truth as oida.utils.lazy_import — so the bundle can never silently drift from
# pyproject's [project.optional-dependencies]. We read every requirement gated
# by an `extra ==` marker (each protocol extra + the `fuzz` extra), map each pip
# distribution name to the import package(s) it actually installs via
# importlib.metadata, and collect_all() those. A build with only a subset of
# extras installed (e.g. the wheels that exist on Windows) just skips the absent
# ones — those protocols still expose `--help` because deps are lazy-imported.
import re as _re
from importlib.metadata import packages_distributions, requires

# dist-name (lowercased) -> set of import package names it provides
_dist_to_imports: dict = {}
for _imp, _dists in packages_distributions().items():
    for _d in _dists:
        _dist_to_imports.setdefault(_d.lower().replace("-", "_"), set()).add(_imp)

# Runtime extras only — never bundle test/doc tooling.
_SKIP_EXTRAS = {"dev", "docs", "all"}
_extra_re = _re.compile(r'extra\s*==\s*["\']([^"\']+)["\']')

# The import package is `oida` but the PyPI distribution is `oida-ics`, and
# importlib.metadata keys off the DISTRIBUTION name -- requires("oida") raises
# PackageNotFoundError and aborts the whole build. Ask packages_distributions()
# (already mapped above) which distribution actually provides `oida`, so this
# keeps working if the distribution is ever renamed again.
_oida_dists = packages_distributions().get("oida") or ["oida-ics"]
_OIDA_DIST = _oida_dists[0]

_wanted_dists: set = set()
for _line in requires(_OIDA_DIST) or []:
    _m = _extra_re.search(_line)
    if not _m or _m.group(1) in _SKIP_EXTRAS:
        continue
    _pip = _line.split(";")[0].split("[")[0]
    for _op in (">", "<", "=", "!", "~", " ", "@"):
        _pip = _pip.split(_op)[0]
    _pip = _pip.strip().lower().replace("-", "_")
    if _pip:
        _wanted_dists.add(_pip)

# Resolve each wanted distribution to its import package(s). Fall back to the
# dist name itself if metadata can't map it (covers same-name pip/import pkgs).
_pkgs_to_collect: set = set()
for _dist in _wanted_dists:
    _pkgs_to_collect |= _dist_to_imports.get(_dist, {_dist})

# ── base (non-extra) deps that ship non-Python data files ────────────────────
# The loop above only sees requirements gated by an `extra ==` marker, so base
# runtime deps are skipped. manuf2 ships a ~3MB data file (manuf2/manuf, the
# Wireshark OUI database) with no .py extension that MacParser() loads at
# runtime for MAC-vendor lookup (oida.utils.ics_logger, protocols/pcap/stats). Without
# collect_all it's dropped from the bundle and the frozen binary raises IOError
# on any MAC lookup. Add such base packages here explicitly.
_pkgs_to_collect |= {"manuf2"}

_collected, _skipped = [], []
for _pkg in sorted(_pkgs_to_collect):
    try:
        _d, _b, _h = collect_all(_pkg)
        datas += _d
        binaries += _b
        hiddenimports += _h
        _collected.append(_pkg)
    except Exception as _exc:
        _skipped.append(f"{_pkg} ({type(_exc).__name__})")

# Surface coverage in the build log so a missing dep is visible, not silent.
print(f"[oida.spec] collected {len(_collected)} dep packages: {sorted(_collected)}")
if _skipped:
    print(f"[oida.spec] skipped (not installed in this build env): {sorted(_skipped)}")

# ── root-level native libs shipped beside (not inside) their package ─────────
# pyads installs adslib.so at the site-packages ROOT, not under pyads/, and its
# loader scans each sys.path entry for "adslib.so". collect_all('pyads') misses
# it (it's a sibling, not package content), so place such root-level shared libs
# at the bundle root — which is on sys.path when frozen — so ctypes can load
# them. (Linux: adslib.so. Windows ads uses TcAdsDll.dll from a TwinCAT install,
# which isn't ours to bundle.)
from importlib.metadata import files as _dist_files

_ROOT_LIB_NAMES = {"adslib.so", "libTcAdsDll.so"}
for _dist in ("pyads",):
    try:
        for _f in _dist_files(_dist) or []:
            # Root-level = no parent directory in the dist layout.
            if _f.name in _ROOT_LIB_NAMES and _f.parent.name in ("", "."):
                binaries.append((str(_f.locate()), "."))
                print(f"[oida.spec] bundled root native lib: {_f.name} (from {_dist})")
    except Exception as _exc:
        print(f"[oida.spec] root-lib scan for {_dist} failed: {type(_exc).__name__}")

hiddenimports = sorted(set(hiddenimports))

a = Analysis(
    ["src/oida/__main__.py"],
    pathex=["src"],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    # Test tooling and GUI/plotting libs are not part of the shipped CLI.
    # (boofuzz IS shipped — it backs the `oida fuzz` subcommand.)
    excludes=["pytest", "_pytest", "IPython", "tkinter", "matplotlib"],
    noarchive=False,
)

pyz = PYZ(a.pure)

# ── Windows version resource (right-click .exe → Properties → Details) ────────
# Built from the installed oida version so it never drifts; PyInstaller stamps
# it into the PE. Guarded to win32: the versioninfo module imports `pefile`
# (a Windows-only dep absent on the Linux runner), and the resource only applies
# to a PE anyway — so on Linux this stays None and is ignored.
import sys as _sys

_version_info = None
if _sys.platform == "win32":
    from importlib.metadata import version as _pkg_version
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo,
        StringFileInfo,
        StringStruct,
        StringTable,
        VarFileInfo,
        VarStruct,
        VSVersionInfo,
    )

    # Distribution name, not import name -- see _OIDA_DIST above.
    _ver = _pkg_version(_OIDA_DIST)
    _parts = _ver.split("+")[0].replace("-", ".").split(".") + ["0", "0", "0", "0"]
    _vnum = tuple(int(x) if x.isdigit() else 0 for x in _parts[:4])
    _version_info = VSVersionInfo(
        ffi=FixedFileInfo(
            filevers=_vnum,
            prodvers=_vnum,
            mask=0x3F,
            flags=0x0,
            OS=0x40004,
            fileType=0x1,
            subtype=0x0,
            date=(0, 0),
        ),
        kids=[
            StringFileInfo(
                [
                    StringTable(
                        "040904B0",
                        [
                            StringStruct("CompanyName", "OIDA"),
                            StringStruct(
                                "FileDescription", "OIDA — ICS/OT security testing framework"
                            ),
                            StringStruct("FileVersion", _ver),
                            StringStruct("InternalName", "oida"),
                            StringStruct("OriginalFilename", "oida.exe"),
                            StringStruct("ProductName", "OIDA"),
                            StringStruct("ProductVersion", _ver),
                        ],
                    )
                ]
            ),
            VarFileInfo([VarStruct("Translation", [0x0409, 1200])]),
        ],
    )

# onedir (COLLECT), NOT onefile: the executable and its libraries live in a
# directory and run in place with ZERO runtime extraction. onefile would unpack
# ~100 MB into $TMPDIR/_MEIxxxx on every run — invasive (temp writes/AV noise)
# and it outright fails on hardened hosts that mount /tmp noexec, which is
# common on the kind of systems this tool runs against. The folder is shipped
# as a per-OS archive (see .github/workflows/build-binaries.yml).
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="oida",
    version=_version_info if _sys.platform == "win32" else None,
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    icon="assets/oida.ico",
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="oida",
)
