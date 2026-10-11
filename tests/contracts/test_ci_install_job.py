"""Contract: the CI install job must cover every user-facing extra.

#54: the 3.14 lane was hand-carved to skip the dnp3 extra when yadnp3 had
no cp314 wheels, the carve-out went stale, and nothing in CI could notice -
the broken extra shipped in two tags. The `install` job added in the same
fix delegates to scripts/ci_install_check.py, which derives its extras from
pyproject.toml at run time and allowlists per-interpreter gaps. That job is
only trustworthy while (a) the ci.yml steps actually call the script,
(b) the script's import-smoke dict covers every installable extra, and
(c) the install matrix spans every test-matrix Python. These contracts
fail when any of those drift.

All checks are source-level (regex/import over ci.yml and the script), so
they run everywhere the contracts suite runs - no docker, no network, no
uv required.
"""

import ast
from pathlib import Path

import pytest

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11 has no stdlib tomllib
    import tomli as tomllib

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"
CHECK_SCRIPT = REPO_ROOT / "scripts" / "ci_install_check.py"

# Must match ALWAYS_SKIP in scripts/ci_install_check.py. dtls is sdist-only
# by design (DTLSSocket compiles C; a compiler-free user install does not
# exist), dev/docs are not user-facing, all re-pulls everything incl. dtls.
EXPECTED_SKIP = {"dtls", "dev", "docs", "all"}


def _pyproject_extras() -> set[str]:
    with open(REPO_ROOT / "pyproject.toml", "rb") as fh:
        return set(tomllib.load(fh)["project"]["optional-dependencies"])


def _script_globals() -> dict:
    tree = ast.parse(CHECK_SCRIPT.read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "ALWAYS_SKIP":
                    return ast.literal_eval(node.value)
    pytest.fail("ci_install_check.py lost its ALWAYS_SKIP definition")
    return {}  # unreachable - pytest.fail raises


def _import_smoke_keys() -> set[str]:
    tree = ast.parse(CHECK_SCRIPT.read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "IMPORT_SMOKE":
                    return set(ast.literal_eval(node.value))
    pytest.fail("ci_install_check.py lost its IMPORT_SMOKE definition")
    return set()  # unreachable - pytest.fail raises


def _install_job() -> dict:
    import yaml

    with open(CI_YML) as fh:
        workflow = yaml.safe_load(fh)
    jobs = workflow.get("jobs") or {}
    if "install" not in jobs:
        pytest.fail(
            "ci.yml has no `install` job - the per-Python wheel-install check "
            "from #54 is gone; user-facing extras can again ship without a "
            "wheel-coverage check on some interpreter"
        )
    return jobs["install"]


class TestScriptInSyncWithPyproject:
    def test_always_skip_is_current(self):
        """The script skips exactly dtls/dev/docs/all.

        Any OTHER extra in ALWAYS_SKIP silently drops out of the
        wheel-coverage check everywhere - that is the #52/#54 failure mode
        again, now hiding in the script instead of a matrix exclude.
        """
        skipped = set(_script_globals())
        assert skipped == EXPECTED_SKIP, (
            f"ci_install_check.py ALWAYS_SKIP is {sorted(skipped)}, expected "
            f"{sorted(EXPECTED_SKIP)}. If a new extra genuinely cannot ship "
            "wheels, that is a pyproject problem to fix, not coverage to drop"
        )

    def test_import_smoke_covers_every_installable_extra(self):
        """One representative import per extra the job installs.

        An extra missing from IMPORT_SMOKE is installed but never imported,
        so a wheel that installs but cannot import still passes CI. Keys
        beyond the current extras mean the dict is stale after an extra was
        renamed/removed.
        """
        covered = _import_smoke_keys()
        expected = _pyproject_extras() - EXPECTED_SKIP
        missing = sorted(expected - covered)
        stale = sorted(covered - expected)
        assert not missing, (
            f"install job installs {missing} but never imports them; add one "
            "representative module each to IMPORT_SMOKE in "
            "scripts/ci_install_check.py"
        )
        assert not stale, (
            f"IMPORT_SMOKE references extras that no longer exist: {stale}; "
            "remove them from scripts/ci_install_check.py"
        )

    def test_allowlist_entries_are_real_extras(self):
        tree = ast.parse(CHECK_SCRIPT.read_text())
        for node in tree.body:
            # ALLOWLIST is an annotated assignment (ALLOWLIST: dict[...] = ...),
            # so match AnnAssign as well as plain Assign.
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
            else:
                continue
            for target in targets:
                if isinstance(target, ast.Name) and target.id == "ALLOWLIST":
                    allowlisted = set().union(*ast.literal_eval(node.value).values())
                    unknown = sorted(allowlisted - _pyproject_extras())
                    assert not unknown, (
                        f"ALLOWLIST references unknown extras {unknown}; "
                        "they were renamed or removed from pyproject"
                    )
                    return
        pytest.fail(
            "no ALLOWLIST assignment found in scripts/ci_install_check.py; "
            "it was renamed or removed and this contract no longer checks it"
        )


class TestCiWiresTheScript:
    def test_install_steps_call_the_script(self):
        """Both install-job steps invoke ci_install_check.py.

        If a step's run line stops calling the script (hand-rolled inline
        command, renamed script), the check silently stops tracking
        pyproject - the contracts above would still pass.
        """
        runs = " ".join(step.get("run") or "" for step in _install_job().get("steps") or [])
        assert "ci_install_check.py check" in runs, (
            "install job no longer runs the wheel-resolution check "
            "(scripts/ci_install_check.py check)"
        )
        assert "ci_install_check.py smoke" in runs, (
            "install job no longer runs the import smoke (scripts/ci_install_check.py smoke)"
        )
        assert "ci_install_check.py list" in runs, (
            "install job no longer derives its install extras from scripts/ci_install_check.py list"
        )


class TestMatrixCoversSupportedPythons:
    def test_install_matrix_matches_test_matrix(self):
        """The install check runs on every interpreter the test matrix runs.

        #52 shipped because the one lane that would have caught the missing
        cp314 wheels was the lane that had been carved out. If the install
        matrix is ever a subset of the test matrix, a Python can regress
        with green CI again.
        """
        import yaml

        with open(CI_YML) as fh:
            workflow = yaml.safe_load(fh)
        test_pythons = {
            e["python-version"] for e in workflow["jobs"]["test"]["strategy"]["matrix"]["include"]
        }
        install_pythons = set(_install_job()["strategy"]["matrix"]["python-version"])
        assert install_pythons >= test_pythons, (
            f"install matrix {sorted(install_pythons)} does not cover the "
            f"test matrix {sorted(test_pythons)}; every supported Python "
            "needs the wheel-install check"
        )


class TestRunsOnTheMatrixInterpreter:
    def test_bare_python_is_the_matrix_interpreter(self):
        """The script steps call bare `python`; it must be the matrix one.

        setup-uv's `python-version` only steers uv, so without a venv on
        PATH (or `activate-environment: true`) `python` is the runner's
        system interpreter and the per-Python check is the same check five
        times over.
        """
        job = _install_job()
        steps = job.get("steps") or []
        setup = next(s for s in steps if "setup-uv" in (s.get("uses") or ""))
        activated = str((setup.get("with") or {}).get("activate-environment")).lower() == "true"
        runs = [(s.get("run") or "", s.get("env") or {}) for s in steps]
        venv_on_path = any(
            "uv venv" in run
            and "GITHUB_PATH" in run
            and ("matrix.python-version" in run or "matrix.python-version" in str(env))
            for run, env in runs
        )
        assert activated or venv_on_path, (
            "install job runs bare `python` without putting a matrix-interpreter "
            "venv on PATH; the check would run on the runner's system Python"
        )
        assert any("--seed" in run for run, _ in runs) or activated, (
            "the venv needs pip: ci_install_check.py shells out to `python -m pip`"
        )

    def test_script_imports_on_python_310(self):
        """3.10 is in the matrix and has no stdlib tomllib."""
        src = CHECK_SCRIPT.read_text()
        assert "import tomli as tomllib" in src, (
            "ci_install_check.py needs the tomli fallback for Python 3.10"
        )
