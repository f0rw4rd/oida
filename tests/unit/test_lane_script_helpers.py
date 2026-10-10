"""Behavioral tests for the shell helpers in scripts/run-all-tests.sh.

release_check.sh sources these helpers, so a bug in one is a release-gate
bug. Each test sources the real script into a small bash harness, stubs
the external commands (docker, uv) as shell functions, and checks the
observable result. No docker, no network.
"""

from __future__ import annotations

import json
import pathlib
import re
import shutil
import subprocess

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
LANES = REPO_ROOT / "scripts" / "run-all-tests.sh"
RELEASE = REPO_ROOT / "scripts" / "release_check.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _run(tmp_path: pathlib.Path, body: str, env: dict | None = None, timeout: int = 20):
    """Run `body` in bash after sourcing run-all-tests.sh; return the result."""
    harness = tmp_path / "h" / "harness.sh"
    harness.parent.mkdir(exist_ok=True)
    harness.write_text(f'set -uo pipefail\nsource "{LANES}"\n{body}\n')
    return subprocess.run(
        ["bash", str(harness)],
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=harness.parent,
        env={"PATH": "/usr/bin:/bin", **(env or {})},
    )


class TestReplayLog:
    def test_replay_terminates_and_does_not_log_itself(self, tmp_path):
        """The replay must bypass the tee: a `cat` through it never ends.

        Before the fix release_check.sh ran `cat "$LOG_FILE"` on the teed
        stdout, so each line read was appended back to the same file - the
        harness would hit the timeout here while filling the disk.
        """
        log = tmp_path / "run.log"
        res = _run(
            tmp_path,
            "start_log t\necho replay-marker\nsleep 0.5\nreplay_log\n",
            env={"OIDA_LOG_FILE": str(log)},
        )
        assert res.returncode == 0, res.stderr
        assert log.read_text().count("replay-marker") == 1, "replay was appended to the log"
        # once live through the tee, once from the replay
        assert res.stdout.count("replay-marker") == 2, res.stdout

    def test_replay_is_noop_without_log(self, tmp_path):
        res = _run(tmp_path, "replay_log\necho done", env={"OIDA_LOG_FILE": "/dev/null"})
        assert res.returncode == 0 and res.stdout.strip() == "done"

    def test_release_gate_replays_via_helper(self):
        code = [ln for ln in RELEASE.read_text().splitlines() if not ln.lstrip().startswith("#")]
        assert any(ln.strip() == "replay_log" for ln in code)
        assert not any(re.search(r"\bcat\b.*LOG_FILE", ln) for ln in code), (
            "release_check.sh must replay through replay_log (original stdout), "
            "never cat the log onto its own teed stdout"
        )


PYTEST_LOG = """\
tests/integration/test_a.py ..F.E
=========================== short test summary info ============================
\x1b[31mFAILED\x1b[0m tests/integration/test_a.py::test_one@modbus - assert 1 == 2
ERROR tests/integration/test_a.py::test_two - fixture 'mock' timed out
ERROR    oida.scanner:scanner.py:12 log line captured from a test
ERROR tests/integration/test_broken.py - ImportError: no module named x
ERROR tests/integration/test_broken2.py
"""


class TestPytestLogParsing:
    def test_rerun_ids_include_fixture_errors(self, tmp_path):
        log = tmp_path / "p1.log"
        log.write_text(PYTEST_LOG)
        res = _run(tmp_path, f'pytest_rerun_ids "{log}"')
        assert res.stdout.split() == [
            "tests/integration/test_a.py::test_one",
            "tests/integration/test_a.py::test_two",
        ]

    def test_collection_errors_are_reported_separately(self, tmp_path):
        log = tmp_path / "p1.log"
        log.write_text(PYTEST_LOG)
        res = _run(tmp_path, f'pytest_collection_errors "{log}"')
        assert res.stdout.split() == [
            "tests/integration/test_broken.py",
            "tests/integration/test_broken2.py",
        ]


def _stale_json(*statuses: tuple[str, str]) -> str:
    return json.dumps({"images": [{"image": i, "status": s} for i, s in statuses]})


NEED_MOCKS_STUBS = """
docker() { echo mock-server; }
uv() {
    case "$*" in
        *"stale --local --json"*)
            n=$(cat "$CALLS" 2>/dev/null || echo 0); echo $((n + 1)) > "$CALLS"
            if [[ $n -eq 0 ]]; then printf '%s' "$FIRST"; return "$FIRST_RC"; fi
            printf '%s' "$SECOND"; return "$SECOND_RC" ;;
        *"up core"*) echo UP-CALLED; return "$UP_RC" ;;
    esac
}
need_mocks; echo "rc=$?"
"""


class TestNeedMocksStaleDecision:
    def _need_mocks(self, tmp_path, first, first_rc, second="", second_rc=0, up_rc=0):
        return _run(
            tmp_path,
            NEED_MOCKS_STUBS,
            env={
                "CALLS": str(tmp_path / "calls"),
                "FIRST": first,
                "FIRST_RC": str(first_rc),
                "SECOND": second,
                "SECOND_RC": str(second_rc),
                "UP_RC": str(up_rc),
            },
        )

    def test_local_stale_refreshed_despite_nonzero_stale_rc(self, tmp_path):
        """stale exits 1 for a MISSING image; the LOCAL-STALE one still refreshes."""
        report = _stale_json(("a", "LOCAL-STALE"), ("b", "MISSING"))
        res = self._need_mocks(tmp_path, report, 1)
        assert "UP-CALLED" in res.stdout and "rc=0" in res.stdout, res.stdout

    def test_unreadable_report_only_warns(self, tmp_path):
        res = self._need_mocks(tmp_path, "", 2)
        assert "UP-CALLED" not in res.stdout
        assert "Could not verify" in res.stdout and "rc=0" in res.stdout

    def test_failed_recheck_is_not_success(self, tmp_path):
        """up fails and the recheck yields no JSON: refuse, don't call it current."""
        res = self._need_mocks(
            tmp_path, _stale_json(("a", "LOCAL-STALE")), 0, second="", second_rc=2, up_rc=1
        )
        assert "rc=1" in res.stdout, res.stdout
        assert "images are current" not in res.stdout

    def test_clean_recheck_after_health_timeout_continues(self, tmp_path):
        res = self._need_mocks(
            tmp_path,
            _stale_json(("a", "LOCAL-STALE")),
            0,
            second=_stale_json(("a", "OK"), ("b", "PROBE-ERROR")),
            second_rc=2,
            up_rc=1,
        )
        assert "images are current" in res.stdout and "rc=0" in res.stdout, res.stdout


class TestNeedUnprivileged:
    # `uv` stub succeeding = the AF_PACKET probe opened a raw socket (privileged).
    def test_privileged_refusal_explains_itself(self, tmp_path):
        res = _run(tmp_path, "uv() { return 0; }\nneed_unprivileged; echo rc=$?")
        assert "rc=1" in res.stdout and "OIDA_ALLOW_PRIVILEGED" in res.stdout

    def test_override_honored(self, tmp_path):
        res = _run(
            tmp_path,
            "uv() { return 0; }\nneed_unprivileged; echo rc=$?",
            env={"OIDA_ALLOW_PRIVILEGED": "1"},
        )
        assert "rc=0" in res.stdout

    def test_root_reaches_the_override(self):
        """Root used to `return 1` before the override check, silently."""
        src = LANES.read_text()
        body = src[src.index("need_unprivileged() {") :]
        body = body[: body.index("\n}\n")]
        assert "-eq 0 ]]; then\n        return 1" not in body, (
            "need_unprivileged must not refuse root before honoring OIDA_ALLOW_PRIVILEGED"
        )
