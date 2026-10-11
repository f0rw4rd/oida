#!/usr/bin/env bash
# run-all-tests.sh - run the whole test suite the safe way: in lanes.
#
# `pytest tests/` in one pass hangs (integration/coverage open real sockets to
# the Docker mocks and fixtures aren't timed). This runs the lanes with the
# right flags each, and keeps going even if a lane fails so you see the full
# picture. The lanes exist because integration/coverage tests open real
# sockets to the Docker mocks and are not fixture-timed, so they must not
# share a pytest session with the strict unit lane.
#
# Usage:
#   ./scripts/run-all-tests.sh [lane] [select-opts] [-- pytest-args]
#
# Lanes (positional, default 'all'):  all | unit | integration | coverage | lab
#   'all' = unit + integration. The coverage lane is opt-in: it is a scorecard
#   suite designed to skip on unreachable targets, which strict mode below would
#   turn into hard failures. It runs non-gating in the coverage-nightly workflow.
#
# Select WHICH tests run within the chosen lane(s):
#   -k, --keyword EXPR   pytest -k expr   (e.g. -k bacnet, -k 'hart or astm',
#                                          -k realstack to run one file by name)
#   -m, --marker  EXPR   pytest -m expr   (protocol/marker, ANDed with the lane's
#                                          base marker; e.g. -m bacnet, -m smoke)
#   --                   pass everything after straight to pytest (e.g. -- -x --lf)
#
#   --coverage  measure line coverage across whichever lanes run and print one
#               combined total at the end (separate lane runs merged via
#               `coverage combine`; a single `pytest --cov` pass would hang).
#   -h, --help  show this usage and exit.
#
# Examples:
#   ./scripts/run-all-tests.sh                         # unit + integration
#   ./scripts/run-all-tests.sh coverage                # scorecard lane (opt-in)
#   ./scripts/run-all-tests.sh lab                     # physical lab (opt-in, needs the lab key)
#   ./scripts/run-all-tests.sh integration -k bacnet   # bacnet integration tests
#   ./scripts/run-all-tests.sh integration -m hart     # hart-marked integration
#   ./scripts/run-all-tests.sh unit -k modbus          # modbus unit tests
#   ./scripts/run-all-tests.sh integration -- -x --lf  # stop at first fail, last-failed
#   ./scripts/run-all-tests.sh unit --coverage         # unit coverage slice
#
# Logging: every run tees its full output to /tmp/oida-tests-<ts>-<pid>.log
# (files older than 7 days are swept). Set OIDA_LOG_FILE=<path> to choose the
# location, /dev/null to disable. Because stdout is now a pipe, child tools
# (pytest, ruff) drop their auto-color; this script's own status colors are
# explicit escape codes and survive.
#
# Strict mode (default): a missing mock, missing optional dependency, missing
# native lib, or unhealthy container makes the depending test FAIL, not skip -
# so the suite can't go green while whole protocols are silently untested. To
# run a subset locally without the full mock+dependency matrix, set
# OIDA_SKIP_MISSING_SERVICES=1 to turn those failures back into skips. This
# runner intentionally leaves that var unset (CI runs strict).
#
# Exit code: 0 only if every lane that ran passed.

set -uo pipefail
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"   # absolute path, for usage()
cd "$(dirname "$0")/.."

GREEN='\033[32m'; RED='\033[31m'; YELLOW='\033[33m'; BLUE='\033[34m'; NC='\033[0m'

usage() { sed -n '2,/^# Exit code/p' "$SELF" | sed 's/^#\s\?//'; }

# ── Shared helpers ───────────────────────────────────────────────────────────
# start_log() is shared (not just called from main()) because release_check.sh
# sources this file and calls it BEFORE its own banner: both scripts must not
# log each other twice. Other helpers (compute_workers, need_mocks) stay below.

# Mirror the run's output into a persistent log file. Called from main() here
# and from release_check.sh (with its own prefix); both guard against
# double-invocation. OIDA_LOG_FILE=<path> overrides the location, /dev/null
# disables.
start_log() {
    local prefix="${1:-tests}"
    [[ -n "${OIDA_LOG_STARTED:-}" ]] && return 0
    OIDA_LOG_STARTED=1
    OIDA_LOG_FILE="${OIDA_LOG_FILE:-/tmp/oida-${prefix}-$(date +%Y%m%d-%H%M%S)-$$.log}"
    [[ "$OIDA_LOG_FILE" == "/dev/null" ]] && return 0
    # Sweep stale logs from previous runs (7 days); ignore failures: a read-only
    # /tmp or a filename pattern outside our prefix must not kill the run.
    find /tmp -maxdepth 1 -name 'oida-*-*.log' -mtime +7 -delete 2>/dev/null || true
    # Keep the pre-tee stdout on a spare fd: replay_log must write there, not
    # through the tee. Anything printed to the teed stdout is appended to the
    # log, so a `cat "$OIDA_LOG_FILE"` on it reads its own output back forever
    # and fills /tmp.
    exec {OIDA_LOG_ORIG_FD}>&1
    exec > >(tee -a "$OIDA_LOG_FILE") 2>&1
    echo -e "${BLUE}Logging to ${OIDA_LOG_FILE}${NC}"
}

# Print the log started by start_log to the ORIGINAL terminal stdout (the fd
# start_log saved), bypassing the tee so the replay is not logged again. No-op
# when logging is off (/dev/null, or start_log never ran in this shell).
replay_log() {
    [[ -n "${OIDA_LOG_ORIG_FD:-}" && -n "${OIDA_LOG_FILE:-}" ]] || return 0
    [[ "$OIDA_LOG_FILE" == "/dev/null" ]] && return 0
    cat "$OIDA_LOG_FILE" >&"$OIDA_LOG_ORIG_FD"
}

# Names of LOCAL-STALE images in a `services.py stale --local --json` report
# read from stdin, comma-separated (empty when none). Exit 1 when stdin is not
# a parseable report with an `images` list.
local_stale_names() {
    python3 -c '
import json, sys
try:
    rows = json.load(sys.stdin)["images"]
    names = [r["image"] for r in rows if r["status"] == "LOCAL-STALE"]
except Exception:
    sys.exit(1)
print(", ".join(names))
'
}

# Nodeids to re-run, from a pytest log's short summary: every `FAILED <id>`
# AND every `ERROR <id>` naming a test (setup/fixture/teardown errors print as
# ERROR, not FAILED; dropping them let a re-run of the rest read as a flake).
# The xdist_group display suffix (`::test@group`) is not part of the nodeid -
# pytest cannot collect it - so it is stripped.
pytest_rerun_ids() {
    sed 's/\x1b\[[0-9;]*m//g' "$1" \
        | sed -n 's/^\(FAILED\|ERROR\) \([^ ]*::[^ ]*\).*/\2/p' \
        | sed 's/@[^@]*$//' \
        | sort -u
}

# Collection errors in a pytest log: `ERROR <file>` with no `::` (a module
# that failed to import). There is no test to re-run and a green re-run of
# the other failures says nothing about them, so callers treat any hit as a
# hard failure, never as a flake.
pytest_collection_errors() {
    sed 's/\x1b\[[0-9;]*m//g' "$1" \
        | sed -n '/^ERROR [^ ]*::/d; s/^ERROR \([^ ][^ ]*\)\( - .*\)\{0,1\}$/\1/p' \
        | sort -u
}

# Sourced by scripts/release_check.sh so the release gate and the daily lanes
# agree on integration parallelism and mock availability. They had drifted:
# -n 8 vs core-clamped workers, compose-project vs container-name mock
# detection, bare `python -m pytest` vs `uv run pytest`. Everything below the
# guard at the bottom only runs when this file is executed, not sourced.

# Integration-lane parallelism. Each integration test spawns a separate `oida`
# subprocess (so one xdist worker occupies ~2 cores) and they all share the one
# docker mock stack, so running a worker per core oversubscribes the machine and
# starves the scans/mocks - timing-sensitive probes then miss their 30-60s
# timeouts and flake. Default to half the cores, clamped to [2, 4]; override with
# OIDA_TEST_WORKERS=<n> (e.g. bump it on a dedicated box, drop it to 2 when other
# worktrees are hammering the same mocks).
compute_workers() {
    if [[ -n "${OIDA_TEST_WORKERS:-}" ]]; then
        echo "$OIDA_TEST_WORKERS"
        return
    fi
    local cores workers
    cores="$(nproc 2>/dev/null || echo 4)"
    workers=$(( cores / 2 ))
    (( workers < 2 )) && workers=2
    (( workers > 4 )) && workers=4
    echo "$workers"
}

need_mocks() {
    echo -e "${YELLOW}Checking mocks (integration/coverage need them up)...${NC}"
    # Detect already-running mocks by container name, not by compose project:
    # the stack may have been started from another worktree (a different project
    # name), so `services.py status` here can miss it and then collide trying to
    # start a second stack on the same network pool.
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -qE 'mock-server|hipserver|conpot'; then
        # Up is not enough: a locally-built :latest can shadow the published
        # image (a stale checkout's `docker build`, an `up --build`), and
        # compose never re-pulls while the container is running. The lane would
        # then assert yesterday's mock behavior - observed as 2 snap7 reds
        # against a python-snap7 2.0.2 image built hours after the tree pinned
        # 3.2.0. `stale --local` compares local images to the registry; on
        # LOCAL-STALE refresh via the same self-start path used when no mocks
        # run (pull overwrites the shadowing tag, up -d recreates). Exit 2
        # (registry unreadable / no docker login) only warns, so offline runs
        # keep today's behavior. Decide on the JSON, not the exit code: stale
        # exits 1 when any image is MISSING/UNCOMMITTED/LATEST-DRIFT and 2 on
        # any PROBE-ERROR, while the same report can still list LOCAL-STALE
        # images that must be refreshed.
        local report recheck stale_names
        report="$(uv run python services.py stale --local --json 2>/dev/null)" || true
        if ! stale_names="$(printf '%s' "$report" | local_stale_names)"; then
            echo -e "${YELLOW}Could not verify local mock freshness (registry unreadable?) - using running mocks.${NC}"
        elif [[ -n "$stale_names" ]]; then
            echo -e "${YELLOW}Running mocks use locally-stale image(s): ${stale_names}${NC}"
            echo -e "${YELLOW}Refreshing from the registry...${NC}"
            if ! uv run python services.py up core; then
                # The refresh's own goal is the image state, not stack health:
                # `up core` also waits on every healthcheck, and an unrelated
                # service that can't go healthy on this host (e.g. an L2 mock
                # pinned to an interface this machine doesn't have) would mask
                # a successful pull. Judge success by re-reading the condition.
                # A recheck with no readable report proves nothing, so it
                # counts as a failed refresh, not as "images are current".
                recheck="$(uv run python services.py stale --local --json 2>/dev/null)" || true
                if stale_names="$(printf '%s' "$recheck" | local_stale_names)" \
                        && [[ -z "$stale_names" ]]; then
                    echo -e "${YELLOW}Refresh reported a health timeout, but images are current - continuing.${NC}"
                else
                    echo -e "${RED}Could not refresh stale mocks (or re-verify them); skipping mock-backed lanes.${NC}"
                    return 1
                fi
            fi
        fi
        echo -e "${GREEN}Mocks already running - using them.${NC}"; return 0
    fi
    echo -e "${YELLOW}No mocks detected - starting core group...${NC}"
    uv run python services.py up core || {
        echo -e "${RED}Could not start mocks; skipping mock-backed lanes.${NC}"; return 1; }
}

# Privilege precheck for the integration lane. Those tests assert the
# unprivileged sandbox's behavior: profinet/ethercat/goose connect failures
# must read "permission", discovery must stay sudo-gated, the fleet contract
# expects connect-permission causes. Run them as root or with CAP_NET_RAW and
# the same code takes different (also valid) routes - ~10 tests fail deep
# into a 25-minute suite, looking exactly like bugs (observed on a
# privileged host: 9 red, one real). Probe with the same ground truth the
# product uses (utils/permissions.py): can this process open AF_PACKET?
# Probe with the interpreter the lanes actually run under (`uv run python`,
# i.e. .venv), not a bare `python3`: file capabilities like CAP_NET_RAW are
# per-inode, so a setcap'd system python3 reports privilege the venv
# interpreter - and the tests - do not have, and vice versa. Also probe
# euid directly, matching permissions.py's root check.
need_unprivileged() {
    # Root is privileged without probing; it still falls through to the
    # OIDA_ALLOW_PRIVILEGED override and the explanation below.
    if [[ ${EUID:-$(id -u)} -ne 0 ]] \
        && ! uv run --quiet python -c "import socket; socket.socket(socket.AF_PACKET, socket.SOCK_RAW).close()" 2>/dev/null; then
        return 0
    fi
    if [[ -n "${OIDA_ALLOW_PRIVILEGED:-}" ]]; then
        echo -e "${YELLOW}Raw-socket privilege detected; OIDA_ALLOW_PRIVILEGED set - running anyway (expect the permission-asserting tests to fail).${NC}"
        return 0
    fi
    echo -e "${RED}This shell has raw-socket privilege (root or CAP_NET_RAW).${NC}"
    echo -e "${RED}The integration suite asserts unprivileged behavior; under privilege ~10 tests fail for environment reasons that read as bugs.${NC}"
    echo -e "${RED}Re-run without sudo/capabilities, or set OIDA_ALLOW_PRIVILEGED=1 to accept those failures.${NC}"
    return 1
}

run_lane() { echo -e "\n${BLUE}== $1 ==${NC}"; shift; "$@" || rc=1; }

main() {
    start_log
    # Parse: lane (positional), --coverage, selection (-k/-m), and a `--` passthrough.
    LANE="all"; COV=0; KEY=""; MARK=""; PYARGS=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --coverage|--cov)               COV=1; shift ;;
            -k|--keyword)  [[ ${2:-} ]] || { echo -e "${RED}$1 needs an argument${NC}"; exit 2; }; KEY="$2";  shift 2 ;;
            -m|--marker)   [[ ${2:-} ]] || { echo -e "${RED}$1 needs an argument${NC}"; exit 2; }; MARK="$2"; shift 2 ;;
            unit|integration|coverage|lab|all)  LANE="$1"; shift ;;
            -h|--help)                      usage; exit 0 ;;
            --)                             shift; PYARGS=("$@"); break ;;
            *) echo -e "${RED}Unknown argument: $1${NC}\n"; usage; exit 2 ;;
        esac
    done
    rc=0

    # Announce the availability-gate mode so a green/red run is unambiguous.
    if [[ -n "${OIDA_SKIP_MISSING_SERVICES:-}" ]]; then
        echo -e "${YELLOW}OIDA_SKIP_MISSING_SERVICES set - missing mocks/deps will SKIP (non-strict).${NC}"
    else
        echo -e "${BLUE}Strict mode: missing mocks/deps FAIL (set OIDA_SKIP_MISSING_SERVICES=1 to skip instead).${NC}"
    fi

    # Per-lane selection. unit/integration keep the addopts default marker
    # (`not network`); coverage keeps its `coverage` marker. A user -m is ANDed with
    # the lane base so neither default is lost. -k and the `--` passthrough apply to
    # every lane that runs.
    SEL=(); CSEL=(); COVMARK="coverage"
    [[ -n "$KEY"  ]] && { SEL+=(-k "$KEY"); CSEL+=(-k "$KEY"); }
    [[ -n "$MARK" ]] && { SEL+=(-m "(not network) and ($MARK)"); COVMARK="(coverage) and ($MARK)"; }
    SEL+=("${PYARGS[@]}"); CSEL+=("${PYARGS[@]}")

    # When --coverage is on, each lane's pytest gets these extra flags; otherwise the
    # array is empty and the commands are byte-for-byte what they were before.
    COV_ARGS=()
    if [[ $COV -eq 1 ]]; then
        COV_ARGS=(--cov=oida --cov-append --cov-report=)
        echo -e "${YELLOW}Coverage on - erasing prior data.${NC}"
        uv run coverage erase
    fi

    WORKERS="$(compute_workers)"

    if [[ "$LANE" == "all" || "$LANE" == "unit" ]]; then
        run_lane "unit + contracts (parallel)" \
            uv run pytest tests/unit tests/contracts -p no:randomly -n auto --dist worksteal \
                "${SEL[@]}" "${COV_ARGS[@]}"
    fi

    if [[ "$LANE" == "all" || "$LANE" == "integration" ]]; then
        if need_unprivileged && need_mocks; then
            run_lane "integration ($WORKERS workers + loadgroup)" \
                uv run pytest tests/integration -p no:randomly -n "$WORKERS" --dist loadgroup \
                    "${SEL[@]}" "${COV_ARGS[@]}"
        else rc=1; fi
    fi

    # Opt-in only, NOT part of `all`. tests/coverage is a scorecard suite: it is
    # designed to skip when a target container is unreachable, and this runner is
    # strict, so including it in `all` turned those designed-in skips into hard
    # failures (hart/can/tase2). It runs non-gating in the coverage-nightly workflow;
    # ask for it explicitly here with `run-all-tests.sh coverage`.
    if [[ "$LANE" == "coverage" ]]; then
        if need_unprivileged && need_mocks; then
            run_lane "coverage (serial)" \
                uv run pytest tests/coverage -m "$COVMARK" -p no:randomly \
                    "${CSEL[@]}" "${COV_ARGS[@]}"
        else rc=1; fi
    fi

    # Opt-in only, NOT part of `all`: real hardware from the private oida-lab
    # config (tools/lab). Serial, because the devices are shared and one power
    # outlet may feed many of them. Strict: a missing key or config fails.
    if [[ "$LANE" == "lab" ]]; then
        run_lane "lab (serial, physical devices)" \
            env OIDA_LAB_STRICT=1 uv run pytest tests/lab -p no:randomly \
                "${SEL[@]}" "${COV_ARGS[@]}"
    fi

    if [[ $COV -eq 1 ]]; then
        echo -e "\n${BLUE}== combined coverage ==${NC}"
        # Merge the per-lane / per-xdist-worker .coverage.* files into one dataset.
        uv run coverage combine || true
        uv run coverage report -m || rc=1
        uv run coverage json -o coverage.json >/dev/null 2>&1 \
            && echo -e "${YELLOW}Machine-readable total written to coverage.json${NC}"
        [[ "$LANE" != "all" ]] && echo -e "${YELLOW}Note: '$LANE'-only run - this is a lane slice, not the project total.${NC}"
    fi

    echo ""
    if [[ $rc -eq 0 ]]; then echo -e "${GREEN}All lanes passed.${NC}"
    else echo -e "${RED}One or more lanes failed (re-run a lone flake serially to confirm).${NC}"; fi
    exit $rc
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
