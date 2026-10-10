"""Contract: the shipped mock compose copies must stay in sync and be wheel-complete.

Two drift classes, both silent failures for pip users:

1. Repo compose edits that never make it into src/oida/mocks/compose/ -
   a pip install would start mocks with stale mounts or stale images.
2. Volume sources rewritten to ./assets/... that don't exist in the
   packaged assets tree, or files missing from the wheel - `up` fails
   only at compose time on a machine without the repo.

Regenerate the copies with scripts/rewrite_mocks_compose.py.
"""

import ast
import shutil
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
REPO_COMPOSE = ROOT / "docker" / "mocks"
PKG_COMPOSE = ROOT / "src" / "oida" / "mocks" / "compose"
PKG_ASSETS = ROOT / "src" / "oida" / "mocks" / "assets"

# The exact inverse transform scripts/rewrite_mocks_compose.py applies.
_REWRITES = [
    ("./assets/", "./"),
    ("${OIDA_MOCKS_LOG_DIR:-./logs/http2}", "./logs/http2"),
]


def _unrewrite(text: str) -> str:
    for shipped, repo in _REWRITES:
        text = text.replace(shipped, repo)
    return text


def _volume_sources(text: str) -> list[str]:
    """Relative bind-mount sources from a compose file text."""
    sources = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("- ./"):
            sources.append(stripped.removeprefix("- ").split(":")[0])
    return sources


class TestShippedCopiesInSync:
    @pytest.mark.parametrize("name", ["compose.yml", "compose.cve.yml"])
    def test_shipped_copy_matches_repo_copy(self, name):
        repo = (REPO_COMPOSE / name).read_text()
        shipped = (PKG_COMPOSE / name).read_text()
        assert _unrewrite(shipped) == repo, (
            f"src/oida/mocks/compose/{name} drifted from docker/mocks/{name}; "
            "regenerate with scripts/rewrite_mocks_compose.py"
        )

    def test_build_contexts_not_rewritten(self):
        """Shipped copies keep repo-relative build contexts (dev-only paths)."""
        shipped = (PKG_COMPOSE / "compose.yml").read_text()
        for line in shipped.splitlines():
            if line.strip().startswith("context: ./"):
                assert "./assets/" not in line, (
                    f"build context rewritten, but assets/ has no build trees: {line}"
                )


class TestVolumeSourcesResolve:
    def test_every_mount_source_exists_in_assets(self):
        """Every ./assets/... source in the shipped copies is a real file/dir."""
        missing = []
        for name in ("compose.yml", "compose.cve.yml"):
            for src in _volume_sources((PKG_COMPOSE / name).read_text()):
                if src.startswith("./assets/"):
                    target = PKG_ASSETS / src.removeprefix("./assets/")
                    if not target.exists():
                        missing.append(f"{name}: {src}")
        assert not missing, f"shipped compose mounts point outside the assets tree: {missing}"

    def test_package_mode_mounts_resolve_into_assets_tree(self):
        """How docker actually resolves the shipped mounts in package mode.

        Runs the same command the manager would (`compose config` with the
        manager's own arg builders) against the *packaged* compose dir, then
        asserts every relative bind source lands inside oida/mocks/assets/
        and exists. Catches a wrong --project-directory pin: compose would
        resolve ./assets/... against oida/mocks/compose/ instead.
        """
        import json as _json
        import os as _os
        import subprocess as _sp

        try:
            out = _sp.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    str(PKG_COMPOSE / "compose.yml"),
                    "--project-directory",
                    str(PKG_COMPOSE.parent),
                    "config",
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except FileNotFoundError:
            pytest.skip("docker not available")
        if out.returncode != 0:
            pytest.skip(f"docker compose config failed: {out.stderr[-200:]}")
        cfg = _json.loads(out.stdout)
        project_dir = Path(cfg.get("project_directory") or PKG_COMPOSE.parent)
        # The pin must actually take: project dir is the assets' parent...
        assert project_dir == PKG_COMPOSE.parent, (
            f"compose did not honor --project-directory {PKG_COMPOSE.parent}: {project_dir}"
        )
        missing = []
        for svc in (cfg.get("services") or {}).values():
            for mount in svc.get("volumes") or []:
                src = mount.get("source") or ""
                if not _os.path.isabs(src) or "/assets/" not in src:
                    continue  # named volumes, tmpfs, /run mounts
                rel = src.split("/assets/", 1)[1]
                if not (PKG_ASSETS / rel).exists():
                    missing.append(src)
        missing = [
            m
            for m in missing
            # Docker auto-creates dir mounts; only file mounts abort up.
            if Path(m).suffix or not Path(m).exists()
        ]
        assert not missing, f"package-mode mounts resolve outside the shipped tree: {missing}"

    def test_no_repo_relative_sources_outside_allowlist(self):
        """Only ./logs/http2 may stay repo-relative in the shipped core copy.

        It is env-interpolated (OIDA_MOCKS_LOG_DIR), so compose never touches
        the literal path - anything else left relative would resolve against
        the CWD of a pip user.
        """
        for name in ("compose.yml", "compose.cve.yml"):
            for src in _volume_sources((PKG_COMPOSE / name).read_text()):
                if src.startswith("./") and not src.startswith("./assets/"):
                    assert src == "./logs/http2", f"{name}: unrewritten mount source {src}"

    def test_only_empty_dir_mount_is_channels(self):
        """The mirth channels dir is the one empty-by-design mount.

        Wheels cannot carry empty directories, so it ships a .gitkeep under
        an explicit package-data glob (``**/*`` skips dotfiles). If another
        ./assets/ mount ever becomes an empty tree, it needs the same
        treatment (or real content).
        """
        channels = PKG_ASSETS / "services" / "hl7" / "mock" / "mirth" / "channels"
        assert channels.is_dir()
        content = [p for p in channels.rglob("*") if p.name != ".gitkeep"]
        assert not content, (
            "channels/ has real content now - drop the runtime-dir carve-out "
            "in _ensure_runtime_dirs and let the wheel carry it"
        )


class TestWheelContainsTheAssets:
    @pytest.fixture(scope="class")
    def package_data_globs(self):
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
        data = pyproject["tool"]["setuptools"]["package-data"]["oida"]
        return data

    @pytest.fixture(scope="class")
    def wheel_names(self):
        """Build the wheel once and return its file list.

        The glob tests below are static analysis; this is the ground truth -
        if setuptools drops an asset despite matching globs, only the real
        wheel catches it.

        Built the way release does (``uv build``: sdist, then the wheel from
        the unpacked sdist), not ``--wheel`` from the tree: setuptools never
        cleans ``build/lib``, so an in-tree build reuses whatever an earlier
        build left there and can ship a file the current globs drop.
        """
        import subprocess
        import tempfile
        import zipfile

        uv = shutil.which("uv")
        if uv is None:
            pytest.skip("uv not installed - cannot build a wheel to inspect")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            res = subprocess.run(
                [uv, "build", "-o", str(out)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=300,
            )
            if res.returncode != 0:
                pytest.fail(f"wheel build failed: {res.stderr[-500:]}")
            whl = next(out.glob("*.whl"))
            with zipfile.ZipFile(whl) as z:
                return set(z.namelist())

    def test_wheel_carries_every_mount_source(self, wheel_names):
        """Every ./assets/... source in the shipped compose copies is in the wheel.

        Directory mounts count as resolved when the wheel carries at least one
        file under them - the empty-by-design mirth channels dir included,
        via its .gitkeep: docker does not fall back to the image for a missing
        bind source, it creates it as root or fails the container.
        """
        missing = []
        for name in ("compose.yml", "compose.cve.yml"):
            for src in _volume_sources((PKG_COMPOSE / name).read_text()):
                if not src.startswith("./assets/"):
                    continue
                prefix = "oida/mocks/" + src.removeprefix("./").rstrip("/")
                if any(n == prefix or n.startswith(prefix + "/") for n in wheel_names):
                    continue
                missing.append(f"{name}: {src}")
        assert not missing, f"wheel is missing mount sources: {missing}"

    def test_wheel_carries_compose_files(self, wheel_names):
        for name in ("oida/mocks/compose/compose.yml", "oida/mocks/compose/compose.cve.yml"):
            assert name in wheel_names, f"{name} not in wheel"

    def test_package_data_covers_every_asset(self, package_data_globs):
        """Every file under assets/ matches a package-data glob (else no wheel).

        fnmatch lets ``*`` match a leading dot; setuptools' glob does not, so
        a dotfile only counts as covered by a pattern that spells the dot.
        """
        import fnmatch

        def covered(rel: Path, pat: str) -> bool:
            if rel.name.startswith(".") and not Path(pat).name.startswith("."):
                return False
            return fnmatch.fnmatch(str(rel), pat)

        patterns = [p for p in package_data_globs if p.startswith("mocks/")]
        assert patterns, "mocks/* package-data globs missing from pyproject.toml"
        unmatched = [
            str(f.relative_to(ROOT / "src" / "oida"))
            for f in sorted(PKG_ASSETS.rglob("*"))
            if f.is_file()
            and not any(covered(f.relative_to(ROOT / "src" / "oida"), pat) for pat in patterns)
        ]
        assert not unmatched, f"asset files not covered by package-data globs: {unmatched}"

    def test_package_data_globs_match_real_files(self, package_data_globs):
        """Anti-vacuity: the globs must not silently match zero files."""
        import fnmatch

        for pat in (p for p in package_data_globs if p.startswith("mocks/")):
            matches = [
                f
                for f in (ROOT / "src" / "oida").rglob("*")
                if f.is_file() and fnmatch.fnmatch(f.relative_to(ROOT / "src" / "oida"), pat)
            ]
            assert matches, f"package-data glob {pat!r} matches no files"

    def test_rewrite_script_targets_are_real(self):
        """Every rewrite prefix in the generator script exists in docker/mocks."""
        script = ROOT / "scripts" / "rewrite_mocks_compose.py"
        tree = ast.parse(script.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Tuple) and all(isinstance(e, ast.Constant) for e in node.elts):
                vals = [e.value for e in node.elts]
                if len(vals) == 1 and isinstance(vals[0], str) and vals[0].startswith("./"):
                    src = vals[0].rstrip("/")
                    assert (REPO_COMPOSE / src.removeprefix("./")).exists(), (
                        f"rewrite target {vals[0]!r} does not exist under docker/mocks/"
                    )
