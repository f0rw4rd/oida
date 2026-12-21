#!/usr/bin/env bash
# release_check.sh - Local release quality gate for OIDA
#
# Usage:
#   ./scripts/release_check.sh          # Quick release check (~2 min)
#   ./scripts/release_check.sh --full   # Full check with integration tests (~25 min)
#
# --full is the release gate of record for the docker-mock integration suite:
# CI does not run it (release.yml passes run_integration: false), because a
# timing flake on a contended hosted runner cost a 60-minute job plus the whole
# publish pipeline. Here a flake costs a serial re-run of just the failures and
# the maintainer decides. A run that reaches step 11 writes .release-evidence.json
# pinned to the commit; a run that skips it says so in the summary. Step 11 is
# self-contained: it detects or starts the core mock group itself.
#
# Test suites run through scripts/run-all-tests.sh (unit lane; shared helpers
# sourced for integration), so the release gate and the daily lanes share one
# definition of interpreter, parallelism, strict mode, and mock detection.
#
# Logging: the full run is teed to /tmp/oida-release-check-<ts>-<pid>.log (the
# run-all-tests.sh helper start_log does it; 7-day sweep; OIDA_LOG_FILE=<path>
# overrides, /dev/null disables). The step-7 lane invocation runs with
# OIDA_LOG_FILE=/dev/null so its output lands in this log only once.
#
# Step 5 probes the container registry, so it needs Docker and network; without
# either it reports SKIP rather than failing. It runs before the integration tests
# deliberately - outdated mock images make step 11 refuse to run, because a pass
# against stale mocks would certify images this release doesn't ship.
#
# Exit codes: 0 = all gates passed, 1 = failure

set -euo pipefail

RED='\033[31m'
GREEN='\033[32m'
YELLOW='\033[33m'
BLUE='\033[34m'
BOLD='\033[1m'
RESET='\033[0m'

FULL=false
[[ "${1:-}" == "--full" ]] && FULL=true

# Shared test-lane helpers (compute_workers, need_mocks) so the release gate
# and the daily lanes cannot drift on integration parallelism or mock
# detection again. Sourcing is side-effect-free: run-all-tests.sh keeps all
# execution under its main() guard.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/run-all-tests.sh"

PASS=0
FAIL=0
SKIP=0
RESULTS=()

# Full-output log, before anything else prints. Shared helper (start_log from
# run-all-tests.sh): this script's output lands in the release log; the step-7
# lane invocation below runs with OIDA_LOG_FILE=/dev/null so its tee here is
# the only capture.
start_log release-check
LOG_FILE="${OIDA_LOG_FILE:-}"

step() {
    local num="$1" name="$2"
    echo ""
    echo -e "${BLUE}${BOLD}[$num] $name${RESET}"
    echo "────────────────────────────────────────"
}

record() {
    local name="$1" status="$2"
    if [[ "$status" == "pass" ]]; then
        RESULTS+=("${GREEN}PASS${RESET}  $name")
        PASS=$((PASS + 1))
    elif [[ "$status" == "skip" ]]; then
        RESULTS+=("${YELLOW}SKIP${RESET}  $name")
        SKIP=$((SKIP + 1))
    else
        RESULTS+=("${RED}FAIL${RESET}  $name")
        FAIL=$((FAIL + 1))
    fi
}

echo -e "${BOLD}OIDA Release Quality Gate${RESET}"
echo "========================="
$FULL && echo -e "Mode: ${YELLOW}full${RESET} (includes integration tests)" \
      || echo -e "Mode: ${BLUE}quick${RESET}"
echo ""

# ── Step 1: Lint ──────────────────────────────────────────────────────────

step 1 "Lint (ruff format --check)"
# Format check on all code; full ruff check deferred to CI (pre-existing issues)
LINT_OK=true
uv run ruff format --check src/oida/ tests/ || LINT_OK=false
if $LINT_OK; then
    echo -e "${GREEN}OK${RESET}"
    record "Lint" "pass"
else
    echo -e "${RED}Lint failed${RESET}"
    record "Lint" "fail"
fi

# ── Step 2: Pre-push quality gates ────────────────────────────────────────

step 2 "Pre-push quality gates (pre-commit)"
# Exactly the hooks `git push` runs: vulture ratchet, structural clones,
# low-assurance test detection, mypy. Without this a release only learns about
# them at push time, with the tag already placed on a commit that can't ship.
# Pre-push stage only - the pre-commit stage runs `ruff check --fix`, which
# would rewrite the tree mid-check; step 1 covers formatting read-only.
if ! command -v pre-commit >/dev/null 2>&1 && ! uv run pre-commit --version >/dev/null 2>&1; then
    echo -e "${YELLOW}Skipped - pre-commit not installed (uv sync --extra dev)${RESET}"
    record "Pre-push quality gates" "skip"
elif uv run pre-commit run --hook-stage pre-push --all-files; then
    echo -e "${GREEN}OK${RESET}"
    record "Pre-push quality gates" "pass"
else
    echo -e "${RED}Pre-push hooks failed - this is the same gate git push enforces${RESET}"
    record "Pre-push quality gates" "fail"
fi

# ── Step 3: Type gate (mypy_gate.py, blocking) ────────────────────────────

step 3 "Type gate (mypy_gate.py, blocking)"
# The pre-push mypy hook above is informational (exit 0 always) - it never
# catches anything. scripts/quality/mypy_gate.py is the real, baseline-diffed
# gate CI runs and blocks on. CI syncs `--extra dev --frozen` only (no protocol
# extras), so run it against an isolated venv with the same extras rather than
# the full-extras dev .venv: extra protocol stubs change what mypy can infer
# and surface findings CI would never see (or hide ones it would).
MYPY_GATE_VENV=".venv-mypy-gate"
if UV_PROJECT_ENVIRONMENT="$MYPY_GATE_VENV" uv sync --extra dev --frozen --quiet \
    && UV_PROJECT_ENVIRONMENT="$MYPY_GATE_VENV" uv run python scripts/quality/mypy_gate.py; then
    echo -e "${GREEN}OK${RESET}"
    record "Type gate" "pass"
else
    echo -e "${RED}mypy_gate.py failed - same gate CI blocks on${RESET}"
    record "Type gate" "fail"
fi

# ── Step 4: Security scan ─────────────────────────────────────────────────

step 4 "Security scan (bandit)"
# The same command as ci.yml's lint job: every severity, pyproject's skips,
# diffed against the baseline. A medium-and-up local filter let 23 low
# findings pass here that CI then failed the v1.1.0 release dry run on.
if uv run bandit -r src/oida/ -c pyproject.toml -b .quality/bandit-baseline.json -q >/dev/null 2>&1; then
    echo -e "${GREEN}OK${RESET}"
    record "Security scan" "pass"
else
    echo -e "${RED}Bandit found issues${RESET}"
    record "Security scan" "fail"
fi

# ── Step 5: Mock images published ────────────────────────────────────────

step 5 "Mock images published (services.py stale)"
# Runs BEFORE the integration tests on purpose: those tests are only meaningful
# against mocks built from the committed source. If the registry is behind, a green
# integration run is testing last month's mocks and proves nothing about this
# release, so step 11 refuses to run rather than reporting a misleading pass.
# Exit 1 = outdated (fail), 2 = could not verify - no Docker or an unreadable
# registry - which is a skip, not a false failure.
set +e
uv run python services.py stale
STALE_RC=$?
set -e
case $STALE_RC in
    0)
        echo -e "${GREEN}OK${RESET}"
        record "Mock images published" "pass"
        ;;
    2)
        echo -e "${YELLOW}Skipped - could not verify (Docker or registry unreachable)${RESET}"
        record "Mock images published" "skip"
        ;;
    *)
        echo -e "${RED}Mock images are outdated - run: python services.py push${RESET}"
        record "Mock images published" "fail"
        ;;
esac

# ── Steps 6-7: Test suites via the lane runner ───────────────────────────
# Delegated to scripts/run-all-tests.sh (sourced above) so the release gate and
# the daily lanes can never drift again on interpreter (uv run vs bare python),
# ordering plugin (-p no:randomly), parallelism, or strict mode. These steps had
# quietly diverged from the lanes exactly as long as they were duplicated.

step 6 "Test collection (import/syntax check)"
if uv run pytest tests/unit/ --collect-only -q --no-header -p no:randomly >/dev/null 2>&1; then
    echo -e "${GREEN}OK${RESET}"
    record "Test collection" "pass"
else
    echo -e "${RED}Test collection failed - import or syntax error in tests${RESET}"
    record "Test collection" "fail"
fi

step 7 "Unit + contract tests (lane runner)"
# One lane invocation: contracts + unit in the same strict, uv-run, parallel
# session run-all-tests.sh uses everywhere. The old fast-first contracts step
# is absorbed here - a stale snapshot now costs the full unit suite before it
# surfaces, which the unification is worth.
if OIDA_LOG_FILE=/dev/null "$SCRIPT_DIR/run-all-tests.sh" unit; then
    echo -e "${GREEN}OK${RESET}"
    record "Unit + contract tests" "pass"
else
    echo -e "${RED}Unit or contract tests failed${RESET}"
    record "Unit + contract tests" "fail"
fi

# ── Step 9: Package build ────────────────────────────────────────────────

step 9 "Package build (sdist + wheel)"
DIST_DIR=$(mktemp -d)
    # Prefer uv build (fast, no extra dependency); fall back to python -m build
    # for environments where uv isn't installed but the build package is.
    if command -v uv >/dev/null 2>&1; then
        BUILD_CMD=(uv build --out-dir "$DIST_DIR")
    else
        BUILD_CMD=(python -m build --outdir "$DIST_DIR")
    fi
    if "${BUILD_CMD[@]}" >/dev/null 2>&1; then
    WHEEL=$(ls "$DIST_DIR"/*.whl 2>/dev/null | head -1)
    if [[ -n "$WHEEL" ]]; then
        echo -e "${GREEN}OK${RESET} - $(basename "$WHEEL")"
        record "Package build" "pass"
    else
        echo -e "${RED}No wheel produced${RESET}"
        record "Package build" "fail"
    fi
else
    echo -e "${RED}Build failed${RESET}"
    record "Package build" "fail"
fi

# ── Step 10: Wheel install + CLI smoke ────────────────────────────────────

step 10 "Wheel install + CLI smoke test"
if [[ -n "${WHEEL:-}" ]]; then
    VENV_DIR=$(mktemp -d)
    # Prefer uv (10x faster venv create + install) when available; fall
    # back to stdlib venv + pip for environments where uv isn't installed.
    if command -v uv >/dev/null 2>&1; then
        INSTALLER="uv"
        uv venv "$VENV_DIR" >/dev/null 2>&1
    else
        INSTALLER="pip"
        python -m venv "$VENV_DIR"
    fi
    # shellcheck disable=SC1091
    source "$VENV_DIR/bin/activate"

    if [[ "$INSTALLER" == "uv" ]]; then
        INSTALL_CMD=(uv pip install "$WHEEL" --quiet)
    else
        INSTALL_CMD=(pip install "$WHEEL" --quiet)
    fi

    if "${INSTALL_CMD[@]}" 2>/dev/null; then
        OK=true
        oida --version >/dev/null 2>&1   || OK=false
        oida modbus --help >/dev/null 2>&1 || OK=false
        if $OK; then
            echo -e "${GREEN}OK${RESET} - wheel installs (${INSTALLER}); oida --version and oida modbus --help work"
            record "Wheel install + CLI" "pass"
        else
            echo -e "${RED}CLI commands failed${RESET}"
            record "Wheel install + CLI" "fail"
        fi
    else
        echo -e "${RED}${INSTALLER} install of wheel failed${RESET}"
        record "Wheel install + CLI" "fail"
    fi

    deactivate
    rm -rf "$VENV_DIR"
else
    echo -e "${YELLOW}Skipped (no wheel from step 9)${RESET}"
    record "Wheel install + CLI" "skip"
fi
rm -rf "$DIST_DIR"

# ── Step 11: Integration tests (--full only) ──────────────────────────────

step 11 "Integration tests (Docker mocks)"
INTEG_STATUS=skip
INTEG_FLAKES=0
if ! $FULL; then
    # Quick mode never runs integration, so it records a skip even when step 5
    # found outdated mocks (step 5 already failed for that): a FAIL here would
    # make .release-evidence.json claim integration ran.
    echo -e "${YELLOW}Skipped (use --full to include)${RESET}"
    record "Integration tests" "skip"
elif [[ "${STALE_RC:-0}" == "1" ]]; then
    # Refuse rather than mislead: the mocks in the registry are behind the committed
    # source (step 5), so a pass here would certify images this release doesn't ship.
    echo -e "${RED}Skipped - mock images are outdated (step 5).${RESET}"
    echo -e "${RED}Testing against them would certify stale mocks; run: python services.py push${RESET}"
    record "Integration tests" "fail"
    INTEG_STATUS=fail
else
    # Mock availability via the shared lane helper: container-name detection
    # (not compose-project) plus auto-start of the core group, so --full is
    # self-contained - no remembered prerequisite step. need_unprivileged
    # first: the suite asserts the unprivileged sandbox's behavior, and a
    # privileged run would fail ~10 tests late in this 25-minute step for
    # environment reasons (see run-all-tests.sh).
    if ! need_unprivileged; then
        echo -e "${RED}Raw-socket privilege detected - see need_unprivileged in run-all-tests.sh${RESET}"
        record "Integration tests" "fail"
        INTEG_STATUS=fail
    elif ! need_mocks; then
        # Covers both refusal modes: mocks absent AND could not start (classic),
        # plus the LOCAL-STALE refresh path that failed mid-refresh.
        echo -e "${RED}Mock services unavailable or locally stale beyond refresh${RESET}"
        record "Integration tests" "fail"
        INTEG_STATUS=fail
    else
        # Two passes. Pass 1 uses the lane runner's parallelism (core-clamped
        # workers, not a hardcoded 8 - a fixed 8 oversubscribes small boxes and
        # manufactures the timing flakes this two-pass protocol exists to
        # classify). loadgroup pins each shared-mock xdist_group to one worker.
        # Pass 2 re-runs only the failures, serially - contention is gone, so a
        # timing flake passes while a real bug fails again. What needed pass 2
        # is reported, not swallowed: that count is the flakiness signal now
        # that CI no longer runs this suite.
        WORKERS="$(compute_workers)"
        PASS1_LOG=$(mktemp)
        if uv run pytest tests/integration/ -p no:randomly -n "$WORKERS" --dist loadgroup -q 2>&1 | tee "$PASS1_LOG"; then
            echo -e "${GREEN}OK${RESET}"
            record "Integration tests" "pass"
            INTEG_STATUS=pass
            rm -f "$PASS1_LOG"
        else
            echo -e "${YELLOW}Parallel pass had failures - re-running just those, serially${RESET}"
            # Select pass 1's failures EXPLICITLY, from its own log. Do not use
            # --lf: that reads .pytest_cache/v/cache/lastfailed, which every
            # other pytest invocation shares, so the set it re-runs is not the
            # set that just failed. Worse, a failure line carries the
            # xdist_group display suffix (`::test@group`), which is not part of
            # the nodeid - pytest cannot collect it, and under `if` the
            # collection error reads as a pass. That let a run report
            # "green serially" while re-running only a subset of pass 1's
            # failures. Strip the suffix and pass nodeids. ERROR lines
            # (setup/fixture errors) re-run too; collection errors have no
            # nodeid and fail outright (pytest_rerun_ids /
            # pytest_collection_errors in run-all-tests.sh).
            mapfile -t RERUN_IDS < <(pytest_rerun_ids "$PASS1_LOG")
            mapfile -t COLLECT_ERRS < <(pytest_collection_errors "$PASS1_LOG")
            rm -f "$PASS1_LOG"
            if [[ ${#COLLECT_ERRS[@]} -gt 0 ]]; then
                echo -e "${RED}Collection errors in the parallel pass (not a flake): ${COLLECT_ERRS[*]}${RESET}"
                record "Integration tests" "fail"
                INTEG_STATUS=fail
            elif [[ ${#RERUN_IDS[@]} -eq 0 ]]; then
                echo -e "${RED}Parallel pass failed but no FAILED/ERROR nodeid could be parsed - this is a bug in this script, not a flake${RESET}"
                record "Integration tests" "fail"
                INTEG_STATUS=fail
            else
                RERUN_LOG=$(mktemp)
                if uv run pytest -p no:randomly "${RERUN_IDS[@]}" -v 2>&1 | tee "$RERUN_LOG"; then
                    INTEG_FLAKES=${#RERUN_IDS[@]}
                    echo -e "${YELLOW}OK on serial re-run - $INTEG_FLAKES test(s) flaked under parallelism${RESET}"
                    record "Integration tests ($INTEG_FLAKES flaked, green serially)" "pass"
                    INTEG_STATUS=flaky-pass
                else
                    echo -e "${RED}Integration tests failed twice - this is a bug, not a flake${RESET}"
                    record "Integration tests" "fail"
                    INTEG_STATUS=fail
                fi
                rm -f "$RERUN_LOG"
            fi
        fi
    fi
fi

# ── Summary ──────────────────────────────────────────────────────────────

echo ""
echo ""
echo -e "${BOLD}Summary${RESET}"
echo "═══════════════════════════════════════"
for r in "${RESULTS[@]}"; do
    echo -e "  $r"
done
echo "───────────────────────────────────────"
echo -e "  ${GREEN}$PASS passed${RESET}  ${RED}$FAIL failed${RESET}  ${YELLOW}$SKIP skipped${RESET}"
if [[ -n "$LOG_FILE" && "$LOG_FILE" != "/dev/null" ]]; then
    echo -e "  Full log: ${BOLD}$LOG_FILE${RESET}"
fi
echo ""

# The integration suite no longer runs in CI (see .github/workflows/release.yml),
# so this run is the only record that it passed. Write it down, pinned to the
# commit, and say so plainly when it did not run at all.
if [[ "$INTEG_STATUS" == "skip" ]]; then
    echo -e "${YELLOW}${BOLD}Integration tests did not run here - and CI does not run them either.${RESET}"
    echo -e "${YELLOW}Before tagging: python services.py up core && ./scripts/release_check.sh --full${RESET}"
    echo ""
else
    cat > .release-evidence.json <<EOF
{
  "commit": "$(git rev-parse HEAD)",
  "dirty": $(git diff --quiet HEAD 2>/dev/null && echo false || echo true),
  "checked_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "integration": "$INTEG_STATUS",
  "flaked_under_parallelism": $INTEG_FLAKES,
  "passed": $PASS,
  "failed": $FAIL,
  "skipped": $SKIP
}
EOF
    echo -e "Evidence written to ${BOLD}.release-evidence.json${RESET} (commit $(git rev-parse --short HEAD))"
    echo ""
fi

if [[ $FAIL -gt 0 ]]; then
    echo -e "${RED}${BOLD}RELEASE CHECK FAILED${RESET}"
    FINAL_RC=1
else
    echo -e "${GREEN}${BOLD}RELEASE CHECK PASSED${RESET}"
    FINAL_RC=0
fi

# Print the full log at the end, after the verdict - a failed gate's evidence
# scrolls by otherwise. No `wait` on the tee process substitution: its stdin
# is this script's own stdout, which closes only at exit, so waiting on it
# deadlocks. replay_log (run-all-tests.sh) writes to the stdout saved before
# the tee: a plain `cat "$LOG_FILE"` here went through the tee, appended the
# log to itself and never reached EOF (an endless replay filling /tmp).
replay_log
exit $FINAL_RC
