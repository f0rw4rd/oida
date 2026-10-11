"""Contract: the release gate runs test suites through the lane runner.

release_check.sh and run-all-tests.sh had drifted in every way duplication
predicts: the gate ran bare ``python -m pytest`` where the lanes run
``uv run pytest``, hardcoded ``-n 8`` where the lane clamps workers to the
box (a fixed 8 manufactures the exact timing-flake class the gate's
two-pass protocol exists to classify), and detected mocks via compose
project where the lane detects by container name (a stack started from
another worktree looks down). The fix makes release_check.sh delegate unit
runs to the lane script and source its helpers for the integration run.

This pins the delegation statically - same approach as
test_ci_install_job.py - so a future edit that reintroduces a private
pytest invocation in the gate fails here, not at the next release.
"""

from __future__ import annotations

import pathlib
import re

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RELEASE = REPO_ROOT / "scripts" / "release_check.sh"
LANES = REPO_ROOT / "scripts" / "run-all-tests.sh"


def _release_src() -> str:
    return RELEASE.read_text()


def test_files_exist():
    assert RELEASE.is_file(), f"missing {RELEASE}"
    assert LANES.is_file(), f"missing {LANES}"


def test_release_gate_sources_lane_helpers():
    """release_check.sh must source run-all-tests.sh (need_mocks/compute_workers)."""
    src = _release_src()
    assert re.search(r'source\s+"\$SCRIPT_DIR/run-all-tests\.sh"', src), (
        "release_check.sh must source run-all-tests.sh for compute_workers/"
        "need_mocks; a private copy re-opens the parallelism/mock-detection drift"
    )
    assert "need_mocks" in src and "compute_workers" in src, (
        "release_check.sh uses the shared helpers it sources"
    )


def test_lane_runner_is_sourced_not_executed_for_helpers():
    """run-all-tests.sh must guard execution so sourcing it is side-effect-free."""
    src = LANES.read_text()
    assert '[[ "${BASH_SOURCE[0]}" == "${0}" ]]' in src, (
        "run-all-tests.sh needs the main() guard: release_check.sh sources it, "
        "and without the guard every release check would also run all lanes"
    )
    assert "compute_workers" in src and "need_mocks" in src, (
        "the helpers release_check.sh sources must live in run-all-tests.sh"
    )


def test_release_gate_has_no_private_pytest_invocations():
    """No bare `python -m pytest` in the gate; pytest runs are uv-run or delegated."""
    private = [
        line.strip()
        for line in _release_src().splitlines()
        if re.search(r"(^|\s|/)python\s+-m\s+pytest", line)
    ]
    assert not private, (
        f"release_check.sh must not invoke pytest directly (uv-managed env; "
        f"delegate to the lane runner): {private}"
    )


def test_release_gate_delegates_unit_lane():
    """Step 7 runs the unit lane script, not an inline unit suite."""
    src = _release_src()
    assert re.search(r'"\$SCRIPT_DIR/run-all-tests\.sh"\s+unit', src), (
        "release_check.sh must run unit+contracts via the lane runner "
        "(run-all-tests.sh unit) so gate and lanes cannot drift"
    )


def test_release_gate_integration_uses_lane_parallelism():
    """Integration pass 1 takes workers from compute_workers, never a constant."""
    src = _release_src()
    hardcoded = re.findall(r"-n\s+\d+", src)
    assert not hardcoded, (
        f"hardcoded xdist worker counts in release_check.sh: {hardcoded}; "
        "use compute_workers (core-clamped) like the lane runner"
    )
    assert '-n "$WORKERS"' in src and "compute_workers" in src


def test_lane_runner_worker_clamp_matches_release_expectations():
    """The clamp the gate now relies on: half the cores, within [2, 4]."""
    src = LANES.read_text()
    # OIDA_TEST_WORKERS override first, then nproc/2 clamped into [2,4].
    assert "OIDA_TEST_WORKERS" in src
    assert re.search(r"workers.*4", src) and re.search(r"workers.*2", src), (
        "core-clamp logic missing from compute_workers - the release gate "
        "inherits its parallelism from this function"
    )


def test_release_gate_mock_detection_is_container_name_based():
    """The gate must not detect mocks via compose-project `ps` (worktree blindspot)."""
    src = _release_src()
    assert "docker compose" not in src, (
        "compose-project-scoped mock detection in release_check.sh misses a "
        "stack started from another worktree; need_mocks (container-name "
        "detection) is the shared, correct check"
    )


def test_stale_mock_refusal_only_applies_to_full_runs():
    """Step 11's outdated-mock refusal must sit behind the --full check.

    It used to run in quick mode too, recording an Integration FAIL and
    writing .release-evidence.json with "integration": "fail" for a run
    that never touched the integration suite.
    """
    src = _release_src()
    step11 = src[src.index('step 11 "') :]
    full_gate = step11.index("if ! $FULL; then")
    refusal = step11.index('"${STALE_RC:-0}" == "1"')
    assert full_gate < refusal, (
        "the STALE_RC refusal in step 11 must be reached only on --full runs"
    )
