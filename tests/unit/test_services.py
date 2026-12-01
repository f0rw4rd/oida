"""Unit tests for services.py - OIDA service manager.

Tests cover:
- Argparse subcommand parsing
- check_port / check_port_udp with mocked sockets
- wait_healthy with mocked subprocess
- list and ports commands with mocked compose config
- up with different stack values
- up-proto label resolution
- clean command (including filesystem cleanup)
- Color output formatting and NO_COLOR support
- Error handling (timeouts, unreachable ports)
- Docker pre-flight check
- _wait_service_healthy direct tests
- cmd_build unknown stack error
- JSON parse error in _get_compose_config
- groups command + data-driven `up <group>` (core + CVE span)
"""

from __future__ import annotations

import json
import os
import argparse
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from oida.mocks import manager as dev


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def mock_run():
    """Patch subprocess.run globally for dev module."""
    with patch.object(dev, "_run") as m:
        m.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        yield m


def _seed_profiles(profiles: list[str]) -> None:
    """Seed the profile-args cache for the all-files compose set.

    Mocked `_run` can't answer `config --profiles`, so tests pre-populate
    the entry `_full_profile_args` would otherwise compute live.
    """
    dev._ALL_PROFILES_CACHE[tuple(dev._all_args())] = profiles


@pytest.fixture(autouse=True)
def _reset_profile_cache():
    """`_full_profile_args` caches per compose-args set; mocked runs poison entries.

    Tests that mock `_run` would leave entries empty for every later
    live-docker test in the same process (pass 1 alone, fail after any
    mocked group test ran first)."""
    dev._ALL_PROFILES_CACHE.clear()
    yield
    dev._ALL_PROFILES_CACHE.clear()


@pytest.fixture()
def mock_subprocess_run():
    """Patch subprocess.run at the subprocess level (for check_port etc)."""
    with patch("subprocess.run") as m:
        m.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        yield m


@pytest.fixture()
def sample_compose_config():
    """Return a realistic compose config dict for testing."""
    return {
        "services": {
            "modbus-mock": {
                "labels": {
                    "oida.group": "modbus",
                    "oida.ports": "502",
                    "oida.description": "Modbus TCP simulator",
                },
                "profiles": [],
            },
            "opcua-mock": {
                "labels": {
                    "oida.group": "opcua",
                    "oida.ports": "4840",
                    "oida.description": "OPC UA server",
                },
                "profiles": ["opcua-extra"],
            },
            "hart-mock": {
                "labels": {
                    "oida.group": "hart",
                    "oida.ports": "5094-5095",
                    "oida.description": "HART-IP gateway",
                },
                "profiles": [],
            },
            "no-label-svc": {
                "labels": {},
                "profiles": [],
            },
        }
    }


@pytest.fixture()
def sample_cve_config():
    """Compose config with CVE services."""
    return {
        "services": {
            "modbus-cve-2024-10918": {
                "labels": {
                    "oida.group": "modbus",
                    "oida.ports": "5030",
                    "oida.description": "Modbus CVE demo",
                    "oida.cve": "CVE-2024-10918",
                },
            },
            "mqtt-cve-2023-1234": {
                "labels": {
                    "oida.group": "mqtt",
                    "oida.ports": "1885",
                    "oida.description": "MQTT CVE demo",
                    "oida.cve": "CVE-2023-1234",
                },
            },
        }
    }


# ---------------------------------------------------------------------------
# Argparse Tests
# ---------------------------------------------------------------------------


@pytest.mark.smoke
class TestArgparse:
    """Test that all subcommands parse correctly."""

    def test_no_args_shows_help(self):
        parser = dev.build_parser()
        args = parser.parse_args([])
        assert args.command is None

    def test_prog_flows_into_help(self, capsys):
        """`oida mocks -h` must advertise itself as `oida mocks`, not services.py."""
        with pytest.raises(SystemExit) as exc:
            dev.main(["-h"], prog="oida mocks")
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "oida mocks" in out
        assert "services.py" not in out

    def test_up_default(self):
        parser = dev.build_parser()
        args = parser.parse_args(["up"])
        assert args.command == "up"
        assert args.stack == "core"

    def test_up_with_stack(self):
        parser = dev.build_parser()
        for stack in ("core", "cve", "all", "hart"):
            args = parser.parse_args(["up", stack])
            assert args.stack == stack

    def test_down(self):
        parser = dev.build_parser()
        args = parser.parse_args(["down"])
        assert args.command == "down"

    def test_restart(self):
        parser = dev.build_parser()
        args = parser.parse_args(["restart"])
        assert args.command == "restart"

    def test_status(self):
        parser = dev.build_parser()
        args = parser.parse_args(["status"])
        assert args.command == "status"

    def test_logs_no_service(self):
        parser = dev.build_parser()
        args = parser.parse_args(["logs"])
        assert args.command == "logs"
        assert args.service == []

    def test_logs_with_services(self):
        parser = dev.build_parser()
        args = parser.parse_args(["logs", "modbus-mock", "opcua-mock"])
        assert args.service == ["modbus-mock", "opcua-mock"]

    def test_build_default(self):
        parser = dev.build_parser()
        args = parser.parse_args(["build"])
        assert args.stack == "core"

    def test_build_with_stack(self):
        parser = dev.build_parser()
        args = parser.parse_args(["build", "cve"])
        assert args.stack == "cve"

    def test_push_default(self):
        parser = dev.build_parser()
        args = parser.parse_args(["push"])
        assert args.command == "push"
        assert args.batch == 10

    def test_push_batch(self):
        parser = dev.build_parser()
        args = parser.parse_args(["push", "--batch", "4"])
        assert args.batch == 4

    def test_clean(self):
        parser = dev.build_parser()
        args = parser.parse_args(["clean"])
        assert args.command == "clean"

    def test_list_command(self):
        parser = dev.build_parser()
        args = parser.parse_args(["list"])
        assert args.command == "list"

    def test_ports_command(self):
        parser = dev.build_parser()
        args = parser.parse_args(["ports"])
        assert args.command == "ports"

    def test_up_cve(self):
        parser = dev.build_parser()
        args = parser.parse_args(["up-cve", "smtp"])
        assert args.command == "up-cve"
        assert args.proto == "smtp"

    def test_up_proto(self):
        parser = dev.build_parser()
        args = parser.parse_args(["up-proto", "hart"])
        assert args.command == "up-proto"
        assert args.group == "hart"

    def test_groups_command_parses(self):
        parser = dev.build_parser()
        args = parser.parse_args(["groups"])
        assert args.command == "groups"

    def test_removed_per_protocol_commands_rejected(self):
        """The old PROTO_SPECS up-<x> commands are gone; argparse must reject them."""
        parser = dev.build_parser()
        for old in ("up-goose", "up-mqtt", "up-modbus-vuln", "up-opener"):
            with pytest.raises(SystemExit):
                parser.parse_args([old])

    def test_all_commands_have_dispatch(self):
        """Every parser subcommand should have a dispatch handler."""
        parser = dev.build_parser()
        # Get all registered subcommand names
        subparsers_action = None
        for action in parser._subparsers._actions:
            if hasattr(action, "_parser_class"):
                subparsers_action = action
                break
        assert subparsers_action is not None
        registered = set(subparsers_action.choices.keys())
        dispatched = set(dev.COMMAND_DISPATCH.keys())
        assert registered == dispatched, f"Missing dispatch: {registered - dispatched}"


class TestPushCommand:
    """Test cmd_push registry guard."""

    def test_push_fails_hard_without_registry(self, monkeypatch):
        """Unset OIDA_REGISTRY must abort before touching docker."""
        monkeypatch.setattr(dev, "_load_dotenv", lambda: None)
        monkeypatch.delenv("OIDA_REGISTRY", raising=False)
        args = SimpleNamespace(batch=10)
        with patch("subprocess.run") as m:
            rc = dev.cmd_push(args)
        assert rc == 1
        m.assert_not_called()


class TestCheckoutOnlyCommands:
    """push/tags/stale hash build contexts in git; package mode has neither."""

    @pytest.mark.parametrize("cmd", ["push", "tags"])
    def test_refused_in_package_mode(self, monkeypatch, capsys, cmd):
        monkeypatch.setattr(dev, "_REPO_ROOT", None)
        monkeypatch.setattr(dev, "_get_compose_config", lambda *a, **k: pytest.fail("ran"))
        rc = dev.COMMAND_DISPATCH[cmd](SimpleNamespace(batch=10, force=False))
        assert rc == 1
        assert "needs a repo checkout" in capsys.readouterr().err

    def test_dir_digest_refuses_missing_dir(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            dev._dir_digest(str(tmp_path / "nope"))

    def test_content_tag_does_not_hash_missing_context(self, monkeypatch, tmp_path):
        monkeypatch.setattr(
            dev, "_run", lambda *a, **k: SimpleNamespace(returncode=128, stdout="", stderr="")
        )
        spec = {"context": str(tmp_path / "nope"), "dockerfile": "Dockerfile", "args": {}}
        with pytest.raises(FileNotFoundError):
            dev._content_tag(spec)
        assert dev._try_content_tag(spec) is None


class TestPushLatestDrift:
    """push must repair a stale `:latest`, not just skip the image as present.

    Presence of the content tag is what makes push skip an image, and that says
    nothing about where `:latest` resolves - so a drifted tag would otherwise be
    reported by `stale` forever and never fixed by `push`.
    """

    BASE = "reg.example/img-a"
    HASH = "deadbeef1234"

    def _setup(self, monkeypatch, tmp_path, *, digests, retag_rc=0):
        """Run cmd_push against one already-published image. Returns the recorded argv."""
        monkeypatch.setattr(dev, "_load_dotenv", lambda: None)
        monkeypatch.setenv("OIDA_REGISTRY", "reg.example")
        monkeypatch.setattr(dev, "_get_compose_config", lambda *a, **k: {})
        monkeypatch.setattr(dev, "_image_tags", lambda cfg: {self.BASE: self.HASH})
        monkeypatch.setattr(dev, "_registry_has", lambda ref: True)  # already published
        monkeypatch.setattr(dev, "_registry_digest", lambda ref: digests.get(ref))
        monkeypatch.setattr(dev, "_context_is_dirty", lambda ctx: False)

        bake = {
            "target": {
                "t1": {
                    "tags": [f"{self.BASE}:latest"],
                    "context": str(tmp_path),
                    "dockerfile": "Dockerfile",
                }
            }
        }
        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if "--print" in cmd:
                return SimpleNamespace(returncode=0, stdout=json.dumps(bake), stderr="")
            if "imagetools" in cmd:
                return SimpleNamespace(returncode=retag_rc, stdout="", stderr="boom")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(dev, "_run", fake_run)
        rc = dev.cmd_push(SimpleNamespace(batch=10, force=False))
        return rc, calls

    @staticmethod
    def _retags(calls):
        return [c for c in calls if "imagetools" in c]

    def test_drifted_latest_is_repointed_at_the_content_tag(self, monkeypatch, tmp_path):
        rc, calls = self._setup(
            monkeypatch,
            tmp_path,
            digests={
                f"{self.BASE}:{self.HASH}": "sha256:new",
                f"{self.BASE}:latest": "sha256:old",
            },
        )
        assert rc == 0
        retags = self._retags(calls)
        assert len(retags) == 1
        # Re-tag in place - copying the published manifest, never a rebuild.
        assert retags[0] == [
            "docker",
            "buildx",
            "imagetools",
            "create",
            "-t",
            f"{self.BASE}:latest",
            f"{self.BASE}:{self.HASH}",
        ]

    def test_aligned_latest_is_left_alone(self, monkeypatch, tmp_path, capsys):
        rc, calls = self._setup(
            monkeypatch,
            tmp_path,
            digests={
                f"{self.BASE}:{self.HASH}": "sha256:same",
                f"{self.BASE}:latest": "sha256:same",
            },
        )
        assert rc == 0
        assert self._retags(calls) == []
        assert "already up to date" in capsys.readouterr().out

    def test_unreadable_digest_is_not_treated_as_drift(self, monkeypatch, tmp_path):
        """A probe that merely failed must never trigger a write to the registry."""
        rc, calls = self._setup(monkeypatch, tmp_path, digests={})
        assert rc == 0
        assert self._retags(calls) == []

    def test_failed_retag_fails_the_command(self, monkeypatch, tmp_path):
        rc, calls = self._setup(
            monkeypatch,
            tmp_path,
            digests={
                f"{self.BASE}:{self.HASH}": "sha256:new",
                f"{self.BASE}:latest": "sha256:old",
            },
            retag_rc=1,
        )
        assert rc == 1
        assert len(self._retags(calls)) == 1


# ---------------------------------------------------------------------------
# stale command / registry probing Tests
# ---------------------------------------------------------------------------


@pytest.mark.smoke
class TestLocalOnlyImages:
    """Images under ``localhost/`` are local builds and must never reach push/stale."""

    CFG = {
        "services": {
            "pub": {"image": "reg.example/oida-mock-a:latest", "build": {"context": "a"}},
            "local": {
                "image": "localhost/oida-mock-dnp3-stepfunc:latest",
                "build": {"context": "b"},
            },
        }
    }

    def test_image_specs_skips_localhost(self):
        specs = dev._image_specs(self.CFG)
        assert list(specs) == ["reg.example/oida-mock-a"]

    def test_push_candidates_exclude_localhost(self, monkeypatch):
        monkeypatch.setattr(dev, "_try_content_tag", lambda spec: "abc123def456")
        tags = dev._image_tags(self.CFG)
        assert "localhost/oida-mock-dnp3-stepfunc" not in tags
        assert set(tags) == {"reg.example/oida-mock-a"}  # the guard is not vacuous


class TestRegistryProbe:
    """_registry_probe must distinguish 'absent' from 'unreadable'."""

    def _probe_with(self, monkeypatch, returncode, stderr):
        monkeypatch.setattr(dev.time, "sleep", lambda s: None)  # skip the retry backoff
        monkeypatch.setattr(
            dev,
            "_run",
            lambda *a, **k: SimpleNamespace(returncode=returncode, stdout="", stderr=stderr),
        )
        return dev._registry_probe("reg/img:tag")

    def test_present_on_success(self, monkeypatch):
        assert self._probe_with(monkeypatch, 0, "") == dev.PROBE_PRESENT

    def test_absent_only_on_manifest_unknown(self, monkeypatch):
        """'manifest unknown' means the repo is readable and the tag truly isn't there."""
        assert self._probe_with(monkeypatch, 1, "manifest unknown") == dev.PROBE_ABSENT
        assert self._probe_with(monkeypatch, 1, "errors: not found") == dev.PROBE_ABSENT

    def test_denied_is_not_absent(self, monkeypatch):
        """A private repo with no login answers exactly like a nonexistent one.

        Treating 'denied' as absence would report published images as never-pushed
        and abort a release over a missing `docker login`.
        """
        assert self._probe_with(monkeypatch, 1, "denied: denied") == dev.PROBE_DENIED
        assert self._probe_with(monkeypatch, 1, "unauthorized") == dev.PROBE_DENIED
        assert self._probe_with(monkeypatch, 1, "i/o timeout") == dev.PROBE_DENIED

    def test_retries_once_before_reporting_denied(self, monkeypatch):
        """A throttled reply looks exactly like a denial, so re-ask once.

        Observed live: an image that answers on its own probed 'denied' under
        48-way concurrency.
        """
        monkeypatch.setattr(dev.time, "sleep", lambda s: None)
        calls = []

        def _run(*a, **k):
            calls.append(1)
            rc = 1 if len(calls) == 1 else 0
            return SimpleNamespace(returncode=rc, stdout="", stderr="denied" if rc else "")

        monkeypatch.setattr(dev, "_run", _run)
        assert dev._registry_probe("reg/img:tag") == dev.PROBE_PRESENT
        assert len(calls) == 2

    def test_absent_is_not_retried(self, monkeypatch):
        """'manifest unknown' is definitive - no point paying for a second probe."""
        monkeypatch.setattr(dev.time, "sleep", lambda s: None)
        calls = []

        def _run(*a, **k):
            calls.append(1)
            return SimpleNamespace(returncode=1, stdout="", stderr="manifest unknown")

        monkeypatch.setattr(dev, "_run", _run)
        assert dev._registry_probe("reg/img:tag") == dev.PROBE_ABSENT
        assert len(calls) == 1

    def test_registry_has_collapses_to_present(self, monkeypatch):
        monkeypatch.setattr(dev.time, "sleep", lambda s: None)
        for rc, err, expect in (
            (0, "", True),
            (1, "manifest unknown", False),
            (1, "denied", False),
        ):
            monkeypatch.setattr(
                dev,
                "_run",
                lambda *a, rc=rc, err=err, **k: SimpleNamespace(
                    returncode=rc, stdout="", stderr=err
                ),
            )
            assert dev._registry_has("reg/img:tag") is expect


@pytest.mark.smoke
class TestRegistryTags:
    """_registry_tags reads the v2 tag catalogue; _repo_hash_tagged interprets it."""

    class _Response:
        """Minimal stand-in for the context-managed object urlopen returns.

        A real class, not SimpleNamespace: `with` looks the dunders up on the type.
        """

        def __init__(self, payload):
            self._body = json.dumps(payload).encode()

        def read(self, *args):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    @classmethod
    def _response(cls, payload):
        return cls._Response(payload)

    def _patch_urlopen(self, monkeypatch, handler):
        dev._registry_tags.cache_clear()  # lru_cached: a stale hit would mask the stub
        monkeypatch.setattr(dev.urllib.request, "urlopen", handler)

    def test_returns_tags_on_success(self, monkeypatch):
        calls = []

        def handler(req, timeout=None):
            calls.append(getattr(req, "full_url", req))
            return self._response({"tags": ["abc123", "latest"]})

        self._patch_urlopen(monkeypatch, handler)
        assert dev._registry_tags("ghcr.io/o/img") == ("abc123", "latest")
        assert calls[0].startswith("https://ghcr.io/v2/o/img/tags/list")

    def test_empty_catalogue_is_empty_not_unknown(self, monkeypatch):
        """A repo with no tags is a fact; it must not be confused with an unreadable one."""
        self._patch_urlopen(monkeypatch, lambda req, timeout=None: self._response({"tags": None}))
        assert dev._registry_tags("ghcr.io/o/img") == ()

    def test_unauthorized_triggers_token_exchange_then_retries(self, monkeypatch):
        seen = []

        def handler(req, timeout=None):
            url = getattr(req, "full_url", req)
            seen.append(url)
            if url.startswith("https://auth.example"):
                return self._response({"token": "t0ken"})
            auth = req.get_header("Authorization") if hasattr(req, "get_header") else None
            if auth is None:
                raise dev.urllib.error.HTTPError(
                    url,
                    401,
                    "unauthorized",
                    {"WWW-Authenticate": 'Bearer realm="https://auth.example/token",service="reg"'},
                    None,
                )
            assert auth == "Bearer t0ken"
            return self._response({"tags": ["latest"]})

        self._patch_urlopen(monkeypatch, handler)
        assert dev._registry_tags("reg.example/o/img") == ("latest",)
        assert any(u.startswith("https://auth.example/token?") for u in seen)

    def test_http_error_is_unknown_not_empty(self, monkeypatch):
        """403 on a private repo must read as "can't tell", never as "has no tags"."""

        def handler(req, timeout=None):
            raise dev.urllib.error.HTTPError(getattr(req, "full_url", req), 403, "denied", {}, None)

        self._patch_urlopen(monkeypatch, handler)
        assert dev._registry_tags("ghcr.io/o/img") is None

    def test_network_failure_is_unknown(self, monkeypatch):
        def handler(req, timeout=None):
            raise dev.urllib.error.URLError("no route to host")

        self._patch_urlopen(monkeypatch, handler)
        assert dev._registry_tags("ghcr.io/o/img") is None

    def test_bare_name_resolves_to_docker_hub_library(self, monkeypatch):
        calls = []

        def handler(req, timeout=None):
            calls.append(getattr(req, "full_url", req))
            return self._response({"tags": ["latest"]})

        self._patch_urlopen(monkeypatch, handler)
        dev._registry_tags("alpine")
        assert calls[0].startswith("https://registry-1.docker.io/v2/library/alpine/tags/list")

    @pytest.mark.parametrize(
        ("tags", "expect"),
        [
            (("abc123", "latest"), True),
            (("latest",), False),
            ((), False),
            (None, None),
        ],
    )
    def test_repo_hash_tagged_interprets_the_catalogue(self, monkeypatch, tags, expect):
        monkeypatch.setattr(dev, "_registry_tags", lambda repo: tags)
        assert dev._repo_hash_tagged("ghcr.io/o/img") is expect


@pytest.mark.smoke
class TestDirtyContexts:
    """_dirty_contexts maps `git status` output onto build contexts by path prefix."""

    def _dirty(self, monkeypatch, porcelain, contexts):
        monkeypatch.setattr(
            dev,
            "_run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout=porcelain, stderr=""),
        )
        return dev._dirty_contexts(contexts)

    def test_matches_file_under_context(self, monkeypatch):
        ctx = str(dev.PROJECT_ROOT / "docker/mocks/services/modbus")
        out = self._dirty(monkeypatch, " M docker/mocks/services/modbus/server.py\n", [ctx])
        assert out == {ctx}

    def test_sibling_prefix_does_not_match(self, monkeypatch):
        """/ctx-other must not count as a change inside /ctx."""
        ctx = str(dev.PROJECT_ROOT / "docker/mocks/services/ads")
        other = " M docker/mocks/services/ads-twincat/server.py\n"
        assert self._dirty(monkeypatch, other, [ctx]) == set()

    def test_rename_uses_destination_path(self, monkeypatch):
        ctx = str(dev.PROJECT_ROOT / "docker/mocks/services/knx")
        line = "R  docker/mocks/services/old/a.py -> docker/mocks/services/knx/a.py\n"
        assert self._dirty(monkeypatch, line, [ctx]) == {ctx}

    def test_clean_tree_is_empty(self, monkeypatch):
        ctx = str(dev.PROJECT_ROOT / "docker/mocks/services/knx")
        assert self._dirty(monkeypatch, "", [ctx]) == set()

    def test_git_failure_degrades_to_empty(self, monkeypatch):
        monkeypatch.setattr(
            dev, "_run", lambda *a, **k: SimpleNamespace(returncode=128, stdout="", stderr="")
        )
        assert dev._dirty_contexts(["/anything"]) == set()


class TestStaleCommand:
    """cmd_stale verdicts and exit codes.

    Exit-code contract, relied on by scripts/release_check.sh step 8:
    0 = current, 1 = outdated (abort the release), 2 = could not verify (skip).
    """

    HASH = "deadbeef1234"

    def _setup(self, monkeypatch, images, *, probe, digest=None, local=None, dirty=(), tags=None):
        """Wire cmd_stale to fake specs. *images* is a list of bare image names.

        *tags* stubs the registry tag listing (``repo -> tuple | None``); the default
        None stands for "could not read the tag list", which is also what keeps these
        tests off the network.
        """
        specs = {
            f"reg.example/{name}": {"context": f"/ctx/{name}", "services": [name]}
            for name in images
        }
        monkeypatch.setenv("OIDA_REGISTRY", "reg.example")
        monkeypatch.setattr(dev, "_load_dotenv", lambda: None)
        monkeypatch.setattr(dev, "_check_docker", lambda: True)
        monkeypatch.setattr(dev, "_get_compose_config", lambda *a, **k: {})
        monkeypatch.setattr(dev, "_image_specs", lambda cfg: specs)
        monkeypatch.setattr(dev, "_content_tag", lambda spec: self.HASH)
        monkeypatch.setattr(dev, "_dirty_contexts", lambda ctxs: {f"/ctx/{d}" for d in dirty})
        monkeypatch.setattr(dev, "_registry_probe", probe)
        monkeypatch.setattr(dev, "_registry_digest", digest or (lambda ref: "sha256:same"))
        monkeypatch.setattr(dev, "_local_ident", local or (lambda ref: None))
        monkeypatch.setattr(dev, "_registry_tags", tags or (lambda repo: None))
        return specs

    def _run_json(self, capsys, **kwargs):
        rc = dev.cmd_stale(SimpleNamespace(json=True, verbose=False, **kwargs))
        payload = json.loads(capsys.readouterr().out)
        return rc, payload

    @staticmethod
    def _both_present(ref):
        return dev.PROBE_PRESENT

    def test_current_exits_zero(self, monkeypatch, capsys):
        self._setup(monkeypatch, ["m"], probe=self._both_present)
        rc, payload = self._run_json(capsys, local=False)
        assert rc == 0
        assert payload["images"][0]["status"] == dev.STALE_OK
        assert payload["outdated"] == 0

    def test_missing_image_blocks(self, monkeypatch, capsys):
        """No tag at all -> genuinely never published -> abort."""
        self._setup(monkeypatch, ["m"], probe=lambda ref: dev.PROBE_ABSENT)
        rc, payload = self._run_json(capsys, local=False)
        assert rc == 1
        assert payload["images"][0]["status"] == dev.STALE_MISSING

    def test_latest_drift_blocks(self, monkeypatch, capsys):
        """Hash tag exists but :latest points elsewhere - compose pins :latest."""
        self._setup(
            monkeypatch,
            ["m"],
            probe=self._both_present,
            digest=lambda ref: "sha256:aa" if ref.endswith(self.HASH) else "sha256:bb",
        )
        rc, payload = self._run_json(capsys, local=False)
        assert rc == 1
        assert payload["images"][0]["status"] == dev.STALE_DRIFT

    def test_package_mode_cannot_verify(self, monkeypatch, capsys):
        """No checkout -> no build contexts to hash -> exit 2, never 1.

        Before the guard every image hashed the same missing dir, got one
        shared bogus tag, and the whole fleet reported outdated (exit 1).
        """
        monkeypatch.setattr(dev, "_REPO_ROOT", None)
        monkeypatch.setattr(dev, "_check_docker", lambda: pytest.fail("must not reach docker"))
        rc = dev.cmd_stale(SimpleNamespace(json=True, verbose=False, local=False))
        assert rc == 2
        assert "needs a repo checkout" in capsys.readouterr().err

    def test_missing_context_is_skipped_not_hashed(self, monkeypatch, capsys):
        self._setup(monkeypatch, ["m", "gone"], probe=self._both_present)

        def tag(spec):
            if spec["context"].endswith("gone"):
                raise FileNotFoundError(spec["context"])
            return self.HASH

        monkeypatch.setattr(dev, "_content_tag", tag)
        rc, payload = self._run_json(capsys, local=False)
        assert rc == 0
        assert [r["image"].rsplit("/", 1)[-1] for r in payload["images"]] == ["m"]

    def test_probe_error_exits_two_not_one(self, monkeypatch, capsys):
        """Unreadable registry is 'cannot verify' (skip), never 'outdated' (abort)."""
        self._setup(monkeypatch, ["m"], probe=lambda ref: dev.PROBE_DENIED)
        rc, payload = self._run_json(capsys, local=False)
        assert rc == 2
        assert payload["images"][0]["status"] == dev.STALE_PROBE_ERROR
        assert payload["outdated"] == 0
        assert payload["unverifiable"] == 1

    def test_uncommitted_blocks_without_probing(self, monkeypatch, capsys):
        """A dirty context can't match any published tag, so don't waste a probe."""

        def _explode(ref):
            raise AssertionError("must not probe a dirty context")

        self._setup(monkeypatch, ["m"], probe=_explode, dirty=["m"])
        rc, payload = self._run_json(capsys, local=False)
        assert rc == 1
        assert payload["images"][0]["status"] == dev.STALE_UNCOMMITTED

    @staticmethod
    def _latest_only(ref):
        return dev.PROBE_PRESENT if ref.endswith(":latest") else dev.PROBE_ABSENT

    def test_repo_with_only_latest_is_untagged_not_outdated(self, monkeypatch, capsys):
        """A `:latest`-only publisher leaves nothing to compare the source against.

        The registry says these repos were never content-tagged, so the missing hash
        tag is not evidence of staleness - report it, don't abort the release.
        """
        self._setup(
            monkeypatch,
            ["a", "b"],
            probe=self._latest_only,
            tags=lambda repo: ("latest",),
        )
        rc, payload = self._run_json(capsys, local=False)
        assert rc == 0
        assert payload["hash_tagging_in_use"] is False
        assert payload["counts"][dev.STALE_UNTAGGED] == 2
        assert payload["outdated"] == 0

    def test_hash_tagged_repo_missing_current_tag_blocks(self, monkeypatch, capsys):
        """The case the gate exists for: `push` tagged this repo once, then it fell behind.

        The old verdict-only heuristic missed it - an image whose *current* hash tag is
        absent contributes no proof that tagging is in use, so a lone straggler looked
        exactly like a repo that was never tagged. Reading the tag list settles it.
        """
        self._setup(
            monkeypatch,
            ["lagging"],
            probe=self._latest_only,
            tags=lambda repo: ("53b7a4bcd050", "latest"),
        )
        rc, payload = self._run_json(capsys, local=False)
        assert rc == 1
        assert payload["hash_tagging_in_use"] is True
        assert payload["images"][0]["status"] == dev.STALE_UNPUBLISHED
        assert payload["outdated"] == 1

    def test_unreadable_tag_list_falls_back_to_the_sweep_heuristic(self, monkeypatch, capsys):
        """No tag catalogue (private repo, registry without one) must not invent a verdict.

        Unknown stays UNPUBLISHED and defers to whether hash tags showed up elsewhere;
        with none, that is a warning rather than a failed release.
        """
        self._setup(monkeypatch, ["a", "b"], probe=self._latest_only, tags=lambda repo: None)
        rc, payload = self._run_json(capsys, local=False)
        assert rc == 0
        assert payload["hash_tagging_in_use"] is False
        assert payload["counts"][dev.STALE_UNPUBLISHED] == 2
        assert payload["outdated"] == 0

    def test_unpublished_blocks_once_hash_tags_are_in_use(self, monkeypatch, capsys):
        """One current image proves hash tagging works -> the laggard is a real fail."""

        def probe(ref):
            if ref.startswith("reg.example/good"):
                return dev.PROBE_PRESENT
            return dev.PROBE_PRESENT if ref.endswith(":latest") else dev.PROBE_ABSENT

        self._setup(monkeypatch, ["good", "lagging"], probe=probe)
        rc, payload = self._run_json(capsys, local=False)
        assert rc == 1
        assert payload["hash_tagging_in_use"] is True
        statuses = {r["image"]: r["status"] for r in payload["images"]}
        assert statuses["good"] == dev.STALE_OK
        assert statuses["lagging"] == dev.STALE_UNPUBLISHED
        assert payload["outdated"] == 1

    def test_local_stale_does_not_block(self, monkeypatch, capsys):
        """A stale local pull is a `docker pull` away - not a release problem."""
        self._setup(
            monkeypatch,
            ["m"],
            probe=self._both_present,
            local=lambda ref: "sha256:old",
        )
        rc, payload = self._run_json(capsys, local=True)
        assert rc == 0
        assert payload["images"][0]["status"] == dev.STALE_LOCAL

    def test_local_unknown_when_never_pulled(self, monkeypatch, capsys):
        """Locally-built images have no RepoDigest, so they aren't comparable."""
        self._setup(monkeypatch, ["m"], probe=self._both_present, local=lambda ref: None)
        rc, payload = self._run_json(capsys, local=True)
        assert rc == 0
        assert payload["images"][0]["status"] == dev.STALE_UNKNOWN

    def test_no_docker_exits_two(self, monkeypatch):
        monkeypatch.setattr(dev, "_load_dotenv", lambda: None)
        monkeypatch.setattr(dev, "_check_docker", lambda: False)
        assert dev.cmd_stale(SimpleNamespace(json=True, verbose=False, local=False)) == 2

    def test_no_images_exits_two(self, monkeypatch, capsys):
        self._setup(monkeypatch, [], probe=self._both_present)
        rc = dev.cmd_stale(SimpleNamespace(json=True, verbose=False, local=False))
        assert rc == 2
        assert "No buildable images" in capsys.readouterr().out

    def test_human_output_lists_only_outdated_by_default(self, monkeypatch, capsys):
        """Default output is the exception list; -v adds the healthy images."""

        def probe(ref):
            if ref.startswith("reg.example/good"):
                return dev.PROBE_PRESENT
            return dev.PROBE_ABSENT

        self._setup(monkeypatch, ["good", "gone"], probe=probe)
        dev.cmd_stale(SimpleNamespace(json=False, verbose=False, local=False))
        quiet = capsys.readouterr().out
        assert "gone" in quiet and "good" not in quiet

        self._setup(monkeypatch, ["good", "gone"], probe=probe)
        dev.cmd_stale(SimpleNamespace(json=False, verbose=True, local=False))
        assert "good" in capsys.readouterr().out

    def test_verbose_shows_the_evidence_behind_each_verdict(self, monkeypatch, capsys):
        """-v has to justify the verdict, not just widen the list.

        Which tags the registry actually serves, and which committed directory produced
        the content tag they were compared against - otherwise a reader has to take the
        classification on faith.
        """
        self._setup(
            monkeypatch,
            ["lagging"],
            probe=self._latest_only,
            tags=lambda repo: ("53b7a4bcd050", "latest"),
        )
        dev.cmd_stale(SimpleNamespace(json=False, verbose=True, local=False))
        out = capsys.readouterr().out
        assert "registry tags: 53b7a4bcd050, latest" in out
        assert "context:" in out and "services:" in out

    def test_unreadable_tag_list_renders_without_crashing(self, monkeypatch, capsys):
        self._setup(monkeypatch, ["lagging"], probe=self._latest_only, tags=lambda repo: None)
        dev.cmd_stale(SimpleNamespace(json=False, verbose=True, local=False))
        assert "registry tags: (none)" in capsys.readouterr().out

    def test_worst_status_sorts_first(self, monkeypatch, capsys):
        def probe(ref):
            if ref.startswith("reg.example/ok"):
                return dev.PROBE_PRESENT
            return dev.PROBE_ABSENT

        self._setup(monkeypatch, ["ok", "zz-gone"], probe=probe)
        _, payload = self._run_json(capsys, local=False)
        assert [r["status"] for r in payload["images"]] == [dev.STALE_MISSING, dev.STALE_OK]


# ---------------------------------------------------------------------------
# check_port / check_port_udp Tests
# ---------------------------------------------------------------------------


class TestCheckPort:
    """Test TCP/UDP port checking with mocked sockets."""

    def test_tcp_port_reachable(self, capsys):
        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        with patch("oida.mocks.manager.socket.create_connection", return_value=mock_conn):
            result = dev.check_port(502, "Modbus")
        assert result is True
        captured = capsys.readouterr()
        assert "[OK]" in captured.out
        assert "Modbus" in captured.out
        assert ":502" in captured.out

    def test_tcp_port_unreachable(self, capsys):
        with patch("oida.mocks.manager.socket.create_connection", side_effect=OSError("refused")):
            result = dev.check_port(502, "Modbus")
        assert result is False
        captured = capsys.readouterr()
        assert "[!!]" in captured.out
        assert "not reachable" in captured.out

    def test_tcp_port_timeout(self, capsys):
        with patch(
            "oida.mocks.manager.socket.create_connection", side_effect=TimeoutError("timed out")
        ):
            result = dev.check_port(4840, "OPC UA")
        assert result is False
        captured = capsys.readouterr()
        assert "[!!]" in captured.out

    def test_udp_port_reachable(self, capsys):
        """UDP port open: sendto succeeds, recvfrom times out (no ICMP rejection)."""
        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)
        mock_sock.recvfrom.side_effect = TimeoutError("timed out")
        with patch("oida.mocks.manager.socket.socket", return_value=mock_sock):
            result = dev.check_port(5094, "HART-IP", udp=True)
        assert result is True
        mock_sock.settimeout.assert_called_once_with(dev.PORT_CHECK_TIMEOUT)
        mock_sock.sendto.assert_called_once()
        captured = capsys.readouterr()
        assert "UDP:5094" in captured.out

    def test_udp_port_connection_refused(self, capsys):
        """UDP port closed: ICMP port unreachable raises ConnectionRefusedError."""
        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)
        mock_sock.recvfrom.side_effect = ConnectionRefusedError("port unreachable")
        # ConnectionRefusedError is raised during the recv, but our code catches it
        # at the outer level since it's a subclass of OSError. However, the code
        # specifically catches ConnectionRefusedError first.
        # Actually, looking at the code: the recvfrom raises ConnectionRefusedError
        # which is NOT caught by the inner try (only TimeoutError is). So it propagates
        # to the outer except ConnectionRefusedError.
        with patch("oida.mocks.manager.socket.socket", return_value=mock_sock):
            result = dev.check_port(5094, "HART-IP", udp=True)
        assert result is False
        captured = capsys.readouterr()
        assert "[!!]" in captured.out
        assert "UDP:5094" in captured.out

    def test_udp_port_os_error(self, capsys):
        """UDP port OSError (e.g. network unreachable) returns False."""
        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)
        mock_sock.sendto.side_effect = OSError("network unreachable")
        with patch("oida.mocks.manager.socket.socket", return_value=mock_sock):
            result = dev.check_port(5094, "HART-IP", udp=True)
        assert result is False
        captured = capsys.readouterr()
        assert "[!!]" in captured.out

    def test_udp_socket_creation_fails(self, capsys):
        """If socket creation fails, return False."""
        with patch("oida.mocks.manager.socket.socket", side_effect=OSError("cannot create")):
            result = dev.check_port(5094, "HART-IP", udp=True)
        assert result is False
        captured = capsys.readouterr()
        assert "[!!]" in captured.out
        assert "UDP:5094" in captured.out

    def test_custom_host(self, capsys):
        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        with patch(
            "oida.mocks.manager.socket.create_connection", return_value=mock_conn
        ) as mock_create:
            dev.check_port(502, "Modbus", host="192.168.1.100")
        mock_create.assert_called_once_with(("192.168.1.100", 502), timeout=dev.PORT_CHECK_TIMEOUT)

    def test_udp_custom_host(self, capsys):
        """UDP check_port with custom host passes the right target."""
        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock(return_value=False)
        mock_sock.recvfrom.side_effect = TimeoutError("timed out")
        with patch("oida.mocks.manager.socket.socket", return_value=mock_sock):
            result = dev.check_port(5094, "HART-IP", udp=True, host="10.0.0.1")
        assert result is True
        mock_sock.sendto.assert_called_once_with(b"\x00", ("10.0.0.1", 5094))

    def test_default_host_from_constant(self, capsys):
        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(return_value=mock_conn)
        mock_conn.__exit__ = MagicMock(return_value=False)
        with patch(
            "oida.mocks.manager.socket.create_connection", return_value=mock_conn
        ) as mock_create:
            dev.check_port(502, "Modbus")
        mock_create.assert_called_once_with((dev.MOCK_HOST, 502), timeout=dev.PORT_CHECK_TIMEOUT)


# ---------------------------------------------------------------------------
# wait_healthy Tests
# ---------------------------------------------------------------------------


class TestWaitHealthy:
    """Test wait_healthy with mocked subprocess calls."""

    def test_all_healthy_immediately(self, capsys):
        """Services that are immediately healthy should return quickly."""
        compose_args = ["-f", "compose.yml"]

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "--format" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="svc-a\nsvc-b\n", stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="healthy\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            result = dev.wait_healthy(compose_args)
        assert result is True
        captured = capsys.readouterr()
        assert "All services healthy" in captured.out

    def test_no_containers(self, capsys):
        """No containers should return False."""
        compose_args = ["-f", "compose.yml"]

        def run_side_effect(cmd, **kwargs):
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            result = dev.wait_healthy(compose_args)
        assert result is False
        captured = capsys.readouterr()
        assert "No containers found" in captured.out

    def test_unhealthy_service_reported(self, capsys):
        """Unhealthy service should be reported but loop continues."""
        compose_args = ["-f", "compose.yml"]
        call_count = {"inspect": 0}

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "--format" in cmd and "Name" in str(cmd):
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="svc-a\n", stderr=""
                )
            if "inspect" in cmd:
                call_count["inspect"] += 1
                # First call: unhealthy, second: healthy
                if call_count["inspect"] <= 1:
                    return subprocess.CompletedProcess(
                        args=cmd, returncode=0, stdout="unhealthy\n", stderr=""
                    )
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="healthy\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            with patch("time.sleep"):
                result = dev.wait_healthy(compose_args)
        assert result is True

    def test_timeout_returns_false(self, capsys):
        """Timeout should return False and show status."""
        compose_args = ["-f", "compose.yml"]

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "--format" in cmd and "Name" in str(cmd):
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="svc-a\n", stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="starting\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            with patch("time.sleep"):
                result = dev.wait_healthy(compose_args, timeout=6)
        assert result is False
        captured = capsys.readouterr()
        assert "Timeout" in captured.out

    def test_services_without_healthcheck_ignored(self, capsys):
        """Services without healthcheck (status='none') should be ignored."""
        compose_args = ["-f", "compose.yml"]

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "--format" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="svc-no-health\n", stderr=""
                )
            if "inspect" in cmd:
                # Returns "none" - no healthcheck defined
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="none\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            result = dev.wait_healthy(compose_args)
        assert result is True

    def test_inspect_failure_treated_as_not_found(self, capsys):
        """#13: Non-zero returncode from inspect means container not found."""
        compose_args = ["-f", "compose.yml"]
        call_count = {"inspect": 0}

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "--format" in cmd and "Name" in str(cmd):
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="svc-a\n", stderr=""
                )
            if "inspect" in cmd:
                call_count["inspect"] += 1
                if call_count["inspect"] <= 1:
                    # First call: inspect fails (container not found)
                    return subprocess.CompletedProcess(
                        args=cmd, returncode=1, stdout="", stderr="not found"
                    )
                # Second call: healthy
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="healthy\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            with patch("time.sleep"):
                result = dev.wait_healthy(compose_args)
        assert result is True


# ---------------------------------------------------------------------------
# _wait_service_healthy Tests
# ---------------------------------------------------------------------------


class TestWaitServiceHealthy:
    """Test _wait_service_healthy directly."""

    def test_healthy_returns_true(self):
        """Service that becomes healthy returns True."""

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "-q" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="abc123\n", stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="healthy\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            result = dev._wait_service_healthy("test-svc", ["-f", "compose.yml"], timeout=10)
        assert result is True

    def test_unhealthy_returns_false(self, capsys):
        """Service that is unhealthy returns False."""

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "-q" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="abc123\n", stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="unhealthy\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            result = dev._wait_service_healthy("test-svc", ["-f", "compose.yml"], timeout=10)
        assert result is False
        captured = capsys.readouterr()
        assert "unhealthy" in captured.out

    def test_no_healthcheck_returns_true(self):
        """Service with no healthcheck (status='none') returns True."""

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "-q" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="abc123\n", stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="none\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            result = dev._wait_service_healthy("test-svc", ["-f", "compose.yml"], timeout=10)
        assert result is True

    def test_timeout_returns_false(self):
        """Service that never becomes healthy times out and returns False."""

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "-q" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="abc123\n", stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="starting\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            with patch("time.sleep"):
                # Use time.time mock to simulate timeout
                times = iter([0, 1, 2, 100])
                with patch("time.time", side_effect=times):
                    result = dev._wait_service_healthy(
                        "test-svc", ["-f", "compose.yml"], timeout=10
                    )
        assert result is False

    def test_no_container_id_retries(self):
        """If container ID is not found initially, retries until timeout."""
        call_count = {"ps": 0}

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "-q" in cmd:
                call_count["ps"] += 1
                if call_count["ps"] <= 1:
                    return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="abc123\n", stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="healthy\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            with patch("time.sleep"):
                times = iter([0, 1, 2, 3])
                with patch("time.time", side_effect=times):
                    result = dev._wait_service_healthy(
                        "test-svc", ["-f", "compose.yml"], timeout=60
                    )
        assert result is True

    def test_inspect_failure_retries(self):
        """Inspect failure (container not found) should retry."""
        call_count = {"inspect": 0}

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd and "-q" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="abc123\n", stderr=""
                )
            if "inspect" in cmd:
                call_count["inspect"] += 1
                if call_count["inspect"] <= 1:
                    return subprocess.CompletedProcess(
                        args=cmd, returncode=1, stdout="", stderr="not found"
                    )
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="healthy\n", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch("subprocess.run", side_effect=run_side_effect):
            with patch("time.sleep"):
                times = iter([0, 1, 2, 3])
                with patch("time.time", side_effect=times):
                    result = dev._wait_service_healthy(
                        "test-svc", ["-f", "compose.yml"], timeout=60
                    )
        assert result is True


def _docker_without_healthcheck(cmd, **kwargs):
    """Fake docker for a running container that defines no healthcheck.

    Real docker evaluates ``{{.State.Health.Status}}`` against a nil
    ``.State.Health`` and exits 1 with a nil-pointer template error; only a
    format guarded by ``{{if .State.Health}}`` renders.
    """
    if "ps" in cmd and "-q" in cmd:
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="abc123\n", stderr="")
    if "ps" in cmd and "--format" in cmd:
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="svc-a\n", stderr="")
    if "inspect" in cmd:
        fmt = cmd[cmd.index("--format") + 1]
        if "{{if .State.Health}}" not in fmt:
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=1,
                stdout="",
                stderr='template: :1:15: executing "" at <.State.Health.Status>: '
                "nil pointer evaluating *container.Health.Status",
            )
        out = fmt.replace("{{if .State.Health}}{{.State.Health.Status}}{{else}}", "")
        out = out.replace("{{end}}", "").replace("{{.State.Status}}", "running")
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=out + "\n", stderr="")
    return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")


class TestNoHealthcheckContainer:
    """M5: a container without a healthcheck must count as up, not time out."""

    def test_wait_service_healthy_accepts_no_healthcheck(self):
        with patch("subprocess.run", side_effect=_docker_without_healthcheck):
            with patch("time.sleep"):
                with patch("time.time", side_effect=iter([0, 1, 2, 3, 100])):
                    result = dev._wait_service_healthy("svc-a", ["-f", "c.yml"], timeout=60)
        assert result is True

    def test_wait_healthy_accepts_no_healthcheck(self):
        with patch("subprocess.run", side_effect=_docker_without_healthcheck):
            with patch("time.sleep"):
                result = dev.wait_healthy(["-f", "c.yml"], timeout=6)
        assert result is True


def _docker_with_crashed_mock(cmd, **kwargs):
    """Fake docker: `good` runs healthy, `crashed` exited on start.

    Mirrors docker: ``compose ps`` without ``-a`` hides exited containers,
    and an exited container without a healthcheck still renders ``none``.
    """
    if "ps" in cmd and "-q" in cmd:
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="cid-crashed\n")
    if "ps" in cmd and "--format" in cmd and "{{.Name}}" in cmd:
        names = "good\ncrashed\n" if "-a" in cmd else "good\n"
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=names, stderr="")
    if "inspect" in cmd:
        ref = cmd[-1]
        state = "running" if ref == "good" else "exited"
        health = "healthy" if ref == "good" else "none"
        fmt = cmd[cmd.index("--format") + 1]
        out = health if fmt.startswith("{{if") else f"{state} {health}"
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=out + "\n", stderr="")
    return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")


class TestExitedContainers:
    """M3: a mock that exited on start must fail the health wait."""

    def test_wait_healthy_sees_exited_container(self, capsys):
        with patch("subprocess.run", side_effect=_docker_with_crashed_mock):
            with patch("time.sleep"):
                result = dev.wait_healthy(["-f", "c.yml"], timeout=6)
        assert result is False
        assert "crashed" in capsys.readouterr().out

    def test_wait_healthy_ignores_exited_container_outside_scope(self, capsys):
        """A crashed CVE mock in the same project must not fail `up core`.

        `ps -a` alone lists every project container; the wait has to ask
        only for the services the compose args define.
        """

        def docker(cmd, **kwargs):
            if "config" in cmd and "--services" in cmd:
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="good\n")
            if "ps" in cmd and "{{.Name}}" in cmd:
                scoped = cmd[-1] == "good"
                names = "good\n" if scoped else "good\ncrashed\n"
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=names)
            return _docker_with_crashed_mock(cmd, **kwargs)

        with patch("subprocess.run", side_effect=docker):
            with patch("time.sleep"):
                result = dev.wait_healthy(["-f", "core.yml"], timeout=6)
        assert result is True
        assert "crashed" not in capsys.readouterr().out

    def test_up_core_waits_on_core_services_only(self):
        with (
            patch.object(dev, "_pull"),
            patch.object(dev, "_clear_conflicting_containers"),
            patch.object(dev, "_get_compose_config"),
            patch.object(dev, "_run"),
            patch.object(dev, "wait_healthy", return_value=True) as wait,
        ):
            rc = dev.cmd_up(
                argparse.Namespace(stack="core", build=False, no_pull=True, quiet_pull=True)
            )
        assert rc == 0
        assert wait.call_args.args[0] == dev._core_args()

    def test_wait_service_healthy_fails_on_exited(self, capsys):
        with patch("subprocess.run", side_effect=_docker_with_crashed_mock):
            with patch("time.sleep"):
                result = dev._wait_service_healthy("crashed", ["-f", "c.yml"], timeout=60)
        assert result is False
        assert "exited" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# list command Tests
# ---------------------------------------------------------------------------


class TestListCommand:
    """Test the list command with mocked compose config."""

    def test_list_shows_core_services(self, mock_run, sample_compose_config, capsys):
        """list command should show services with oida.group labels."""
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps(sample_compose_config), stderr=""
        )

        with patch.object(dev, "_get_compose_config") as mock_config:
            # First call = core config, second call = CVE config
            mock_config.side_effect = [sample_compose_config, {"services": {}}]
            args = SimpleNamespace(command="list")
            dev.cmd_list(args)

        captured = capsys.readouterr()
        assert "Core Services" in captured.out
        assert "CVE Services" in captured.out

    def test_list_shows_groups_and_descriptions(self, capsys):
        """Service group names and descriptions should appear in output."""
        config = {
            "services": {
                "hart-mock": {
                    "labels": {
                        "oida.group": "hart",
                        "oida.ports": "5094",
                        "oida.description": "HART-IP gateway",
                    }
                }
            }
        }
        with patch.object(dev, "_get_compose_config") as mock_config:
            mock_config.side_effect = [config, {"services": {}}]
            dev.cmd_list(SimpleNamespace(command="list"))

        captured = capsys.readouterr()
        assert "hart" in captured.out
        assert "5094" in captured.out
        assert "HART-IP gateway" in captured.out

    def test_list_shows_cve_info(self, capsys, sample_cve_config):
        """CVE services should show CVE identifiers."""
        with patch.object(dev, "_get_compose_config") as mock_config:
            mock_config.side_effect = [{"services": {}}, sample_cve_config]
            dev.cmd_list(SimpleNamespace(command="list"))

        captured = capsys.readouterr()
        assert "CVE-2024-10918" in captured.out
        assert "CVE-2023-1234" in captured.out

    def test_list_skips_services_without_group(self, capsys):
        """Services without oida.group label should be excluded."""
        config = {
            "services": {
                "no-label": {"labels": {}},
                "labeled": {
                    "labels": {
                        "oida.group": "modbus",
                        "oida.ports": "502",
                        "oida.description": "Modbus",
                    }
                },
            }
        }
        with patch.object(dev, "_get_compose_config") as mock_config:
            mock_config.side_effect = [config, {"services": {}}]
            dev.cmd_list(SimpleNamespace(command="list"))

        captured = capsys.readouterr()
        assert "no-label" not in captured.out
        assert "modbus" in captured.out


# ---------------------------------------------------------------------------
# ports command Tests
# ---------------------------------------------------------------------------


class TestPortsCommand:
    """Test the ports command with mocked docker output."""

    def _make_ps_json(self, containers: list[dict]) -> str:
        """Build JSON output like docker compose ps --format json."""
        return "\n".join(json.dumps(c) for c in containers)

    def test_ports_no_running_services(self, mock_run, capsys):
        """No running services should show helpful message."""
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr=""
        )
        dev.cmd_ports(SimpleNamespace(command="ports"))
        captured = capsys.readouterr()
        assert "No running services" in captured.out

    def test_ports_shows_running_containers(self, capsys):
        """Running containers should show port/protocol/status."""
        ps_json = self._make_ps_json(
            [
                {
                    "Name": "modbus-mock",
                    "State": "running",
                    "Health": "healthy",
                    "Publishers": [{"PublishedPort": 502, "TargetPort": 502, "Protocol": "tcp"}],
                }
            ]
        )
        inspect_output = "modbus"

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout=ps_json, stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout=inspect_output, stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch.object(dev, "_run", side_effect=run_side_effect):
            dev.cmd_ports(SimpleNamespace(command="ports"))

        captured = capsys.readouterr()
        assert "502" in captured.out
        assert "modbus" in captured.out

    def test_ports_detects_healthy_state(self, capsys):
        """healthy containers should show green status."""
        ps_json = self._make_ps_json(
            [
                {
                    "Name": "svc-a",
                    "State": "running",
                    "Health": "healthy",
                    "Publishers": [{"PublishedPort": 1234, "TargetPort": 1234, "Protocol": "tcp"}],
                }
            ]
        )

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout=ps_json, stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="test-proto", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch.object(dev, "_run", side_effect=run_side_effect):
            dev.cmd_ports(SimpleNamespace(command="ports"))

        captured = capsys.readouterr()
        assert "healthy" in captured.out

    def test_ports_deduplicates(self, capsys):
        """Same port:name should not appear twice."""
        ps_json = self._make_ps_json(
            [
                {
                    "Name": "svc",
                    "State": "running",
                    "Health": "",
                    "Publishers": [
                        {"PublishedPort": 502, "TargetPort": 502, "Protocol": "tcp"},
                        {"PublishedPort": 502, "TargetPort": 502, "Protocol": "tcp"},
                    ],
                }
            ]
        )

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout=ps_json, stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout="modbus", stderr=""
                )
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch.object(dev, "_run", side_effect=run_side_effect):
            dev.cmd_ports(SimpleNamespace(command="ports"))

        captured = capsys.readouterr()
        # Port 502 should appear exactly once in the table (not counting header)
        lines_with_502 = [
            line for line in captured.out.split("\n") if "502" in line and "modbus" in line
        ]
        assert len(lines_with_502) == 1

    def test_ports_fallback_to_ports_string(self, capsys):
        """Falls back to parsing Ports string if Publishers is empty."""
        ps_json = self._make_ps_json(
            [
                {
                    "Name": "old-svc",
                    "State": "running",
                    "Health": "",
                    "Publishers": [],
                    "Ports": "0.0.0.0:9999->9999/tcp",
                }
            ]
        )

        def run_side_effect(cmd, **kwargs):
            if "ps" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout=ps_json, stderr=""
                )
            if "inspect" in cmd:
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="test", stderr="")
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch.object(dev, "_run", side_effect=run_side_effect):
            dev.cmd_ports(SimpleNamespace(command="ports"))

        captured = capsys.readouterr()
        assert "9999" in captured.out

    def _probes(self, container: dict) -> list[tuple[int, bool]]:
        ps_json = self._make_ps_json([container])

        def run_side_effect(cmd, **kwargs):
            out = ps_json if "ps" in cmd else "knx" if "inspect" in cmd else ""
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=out, stderr="")

        probes: list[tuple[int, bool]] = []
        with (
            patch.object(dev, "_run", side_effect=run_side_effect),
            patch.object(dev, "check_port", lambda p, n, udp=False: probes.append((p, udp))),
        ):
            dev.cmd_ports(SimpleNamespace(command="ports"))
        return sorted(probes)

    def test_tcp_and_udp_on_one_port_probe_both(self):
        """knx publishes 3671 on tcp and udp: one probe each, not one UDP probe
        (where a timeout counts as open) standing in for both."""
        ports = "0.0.0.0:3671->3671/tcp, 0.0.0.0:3671->3671/udp"
        container = {
            "Name": "knx",
            "State": "running",
            "Health": "healthy",
            # Publishers without a Protocol field (some compose versions).
            "Publishers": [
                {"PublishedPort": 3671, "TargetPort": 3671},
                {"PublishedPort": 3671, "TargetPort": 3671},
            ],
            "Ports": ports,
        }
        assert self._probes(container) == [(3671, False), (3671, True)]
        container["Publishers"] = [
            {"PublishedPort": 3671, "TargetPort": 3671, "Protocol": "tcp"},
            {"PublishedPort": 3671, "TargetPort": 3671, "Protocol": "udp"},
        ]
        assert self._probes(container) == [(3671, False), (3671, True)]
        container["Publishers"] = []
        assert self._probes(container) == [(3671, False), (3671, True)]

    def test_udp_only_port_probes_udp(self):
        container = {
            "Name": "bacnet",
            "State": "running",
            "Health": "",
            "Publishers": [{"PublishedPort": 47808, "TargetPort": 47808}],
            "Ports": "0.0.0.0:47808->47808/udp",
        }
        assert self._probes(container) == [(47808, True)]


# ---------------------------------------------------------------------------
# up command Tests
# ---------------------------------------------------------------------------


class TestUpCommand:
    """Test the up command with different stack values."""

    @staticmethod
    def _up_args(stack, *, build=False, no_pull=False, quiet_pull=False, with_cve=False):
        return SimpleNamespace(
            stack=stack, build=build, no_pull=no_pull, quiet_pull=quiet_pull, with_cve=with_cve
        )

    def test_up_core(self, mock_run):
        with patch.object(dev, "wait_healthy", return_value=True):
            result = dev.cmd_up(self._up_args("core", build=True))
        assert result == 0
        # Should call docker compose up with core file + --build (build path skips pull).
        # A conflict-check preflight (docker compose config) now runs first, so locate
        # the up call rather than assuming it is the first _run() call.
        mock_run.assert_called()
        up_calls = [
            c[0][0]
            for c in mock_run.call_args_list
            if dev.COMPOSE_CORE in c[0][0] and "up" in c[0][0]
        ]
        assert up_calls, "expected a 'docker compose up' call with the core compose file"
        assert "--build" in up_calls[0]

    def test_up_cve(self, mock_run):
        with patch.object(dev, "wait_healthy", return_value=True):
            result = dev.cmd_up(self._up_args("cve", no_pull=True))
        assert result == 0
        first_call_args = mock_run.call_args_list[0][0][0]
        assert dev.COMPOSE_CVE in first_call_args
        assert "--profile" in first_call_args
        assert "vuln-services" in first_call_args

    def test_up_all(self, mock_run):
        with patch.object(dev, "wait_healthy", return_value=True):
            result = dev.cmd_up(self._up_args("all", no_pull=True))
        assert result == 0

    def test_up_quiet_pull_threads_through(self, mock_run):
        """--quiet-pull should suppress pull stderr (default shows docker progress)."""
        with patch.object(dev, "wait_healthy", return_value=True):
            with patch.object(dev, "_pull") as mock_pull:
                dev.cmd_up(self._up_args("core", quiet_pull=True))
        assert mock_pull.call_args.kwargs["quiet"] is True
        with patch.object(dev, "wait_healthy", return_value=True):
            with patch.object(dev, "_pull") as mock_pull:
                dev.cmd_up(self._up_args("core"))
        assert mock_pull.call_args.kwargs["quiet"] is False  # loud by default

    def test_up_unknown_stack_delegates_to_group_path(self, mock_run):
        """Unknown stack names should delegate to the data-driven group path."""
        with patch.object(dev, "_up_proto_impl", return_value=0) as mock_proto:
            result = dev.cmd_up(self._up_args("hart"))
        assert result == 0
        mock_proto.assert_called_once_with(
            "hart", quiet_pull=False, with_cve=False, build=False, no_pull=False
        )

    def test_up_group_no_pull_threads_through(self, mock_run):
        """--no-pull must survive into the group path: the group up used to pull
        unconditionally, silently reverting a locally built image (an unpushable
        fix, an unpublished mock) to registry :latest."""
        with patch.object(dev, "_up_proto_impl", return_value=0) as mock_proto:
            result = dev.cmd_up(self._up_args("ethercat", no_pull=True))
        assert result == 0
        assert mock_proto.call_args.kwargs["no_pull"] is True

    def test_up_group_build_threads_through(self, mock_run):
        with patch.object(dev, "_up_proto_impl", return_value=0) as mock_proto:
            result = dev.cmd_up(self._up_args("hart", build=True))
        assert result == 0
        assert mock_proto.call_args.kwargs["build"] is True

    def test_up_returns_1_on_unhealthy(self, mock_run):
        with patch.object(dev, "wait_healthy", return_value=False):
            with patch.object(dev, "_pull"):
                result = dev.cmd_up(self._up_args("core"))
        assert result == 1


# ---------------------------------------------------------------------------
# up-proto Tests
# ---------------------------------------------------------------------------


class TestUpProto:
    """Test up-proto label resolution with mocked compose config."""

    def test_resolves_services_by_group(self, sample_compose_config):
        """Should find services matching oida.group label."""
        with patch.object(dev, "_get_compose_config", return_value=sample_compose_config):
            services = dev._resolve_services_by_group("hart", ["-f", "compose.yml"])
        assert services == ["hart-mock"]

    def test_resolves_services_with_config_param(self, sample_compose_config):
        """Should use provided config instead of calling _get_compose_config."""
        # Should NOT call _get_compose_config when config is provided
        with patch.object(dev, "_get_compose_config") as mock_config:
            services = dev._resolve_services_by_group(
                "hart", ["-f", "compose.yml"], config=sample_compose_config
            )
        mock_config.assert_not_called()
        assert services == ["hart-mock"]

    def test_resolves_multiple_services(self, sample_compose_config):
        """Multiple services with same group should all be returned."""
        config = {
            "services": {
                "mqtt-a": {"labels": {"oida.group": "mqtt"}, "profiles": []},
                "mqtt-b": {"labels": {"oida.group": "mqtt"}, "profiles": []},
            }
        }
        with patch.object(dev, "_get_compose_config", return_value=config):
            services = dev._resolve_services_by_group("mqtt", ["-f", "compose.yml"])
        assert services == ["mqtt-a", "mqtt-b"]

    def test_no_matching_group_returns_empty(self, sample_compose_config):
        with patch.object(dev, "_get_compose_config", return_value=sample_compose_config):
            services = dev._resolve_services_by_group("nonexistent", ["-f", "compose.yml"])
        assert services == []

    def test_up_proto_no_match_shows_available(self, mock_run, sample_compose_config, capsys):
        """No match should list available groups and return 1."""
        with patch.object(dev, "_get_compose_config", return_value=sample_compose_config):
            result = dev._up_proto_impl("nonexistent")
        assert result == 1
        captured = capsys.readouterr()
        assert "No services found" in captured.out
        assert "Available groups" in captured.out
        # Should list actual groups
        assert "modbus" in captured.out
        assert "hart" in captured.out

    def test_up_proto_returns_1_when_a_service_is_unhealthy(self, mock_run, capsys):
        """M1: one unhealthy service must fail `up <group>`, naming it."""
        config = {
            "services": {
                "a-mock": {"labels": {"oida.group": "g"}, "profiles": []},
                "b-mock": {"labels": {"oida.group": "g"}, "profiles": []},
            }
        }
        with patch.object(dev, "_get_compose_config", return_value=config):
            with patch.object(
                dev, "_wait_service_healthy", side_effect=lambda svc, *a, **k: svc == "a-mock"
            ):
                result = dev._up_proto_impl("g", no_pull=True)
        assert result == 1
        out = capsys.readouterr().out
        assert "a-mock" in out
        assert "b-mock" in out and "not healthy" in out

    def test_up_proto_activates_profiles(self, mock_run, capsys):
        """Services with profiles should have --profile args."""
        config = {
            "services": {
                "goose-pub": {
                    "labels": {
                        "oida.group": "goose",
                        "oida.ports": "L2",
                        "oida.description": "GOOSE publisher",
                    },
                    "profiles": ["goose-l2"],
                }
            }
        }
        with patch.object(dev, "_get_compose_config", return_value=config):
            with patch.object(dev, "_wait_service_healthy", return_value=True):
                result = dev._up_proto_impl("goose")

        assert result == 0
        # Check that --profile goose-l2 was passed
        up_call = None
        for c in mock_run.call_args_list:
            args = c[0][0]
            if "up" in args:
                up_call = args
                break
        assert up_call is not None
        assert "--profile" in up_call
        assert "goose-l2" in up_call

    def test_up_proto_no_pull_skips_pull(self, mock_run, capsys):
        """--no-pull must skip _pull in the group path, or a locally built image
        gets reverted to registry :latest (same contract as the core stacks)."""
        config = {
            "services": {
                "goose-pub": {
                    "labels": {
                        "oida.group": "goose",
                        "oida.ports": "L2",
                        "oida.description": "GOOSE publisher",
                    },
                    "profiles": ["goose-l2"],
                }
            }
        }
        with patch.object(dev, "_get_compose_config", return_value=config):
            with patch.object(dev, "_wait_service_healthy", return_value=True):
                with patch.object(dev, "_pull") as mock_pull:
                    assert dev._up_proto_impl("goose", no_pull=True) == 0
        mock_pull.assert_not_called()

    def test_up_proto_build_passes_build_flag(self, mock_run, capsys):
        """--build skips the pull and asks compose to rebuild."""
        config = {
            "services": {
                "goose-pub": {
                    "labels": {
                        "oida.group": "goose",
                        "oida.ports": "L2",
                        "oida.description": "GOOSE publisher",
                    },
                    "profiles": ["goose-l2"],
                }
            }
        }
        with patch.object(dev, "_get_compose_config", return_value=config):
            with patch.object(dev, "_wait_service_healthy", return_value=True):
                with patch.object(dev, "_pull") as mock_pull:
                    result = dev._up_proto_impl("goose", build=True)
        assert result == 0
        mock_pull.assert_not_called()
        up_call = next(c[0][0] for c in mock_run.call_args_list if "up" in c[0][0])
        assert "--build" in up_call

        assert result == 0
        # Check that --profile goose-l2 was passed
        up_call = None
        for c in mock_run.call_args_list:
            args = c[0][0]
            if "up" in args:
                up_call = args
                break
        assert up_call is not None
        assert "--profile" in up_call
        assert "goose-l2" in up_call

    def test_up_proto_deduplicates_profiles(self, mock_run, capsys):
        """#1: Duplicate profiles should only appear once."""
        config = {
            "services": {
                "svc-a": {
                    "labels": {"oida.group": "test"},
                    "profiles": ["shared-profile"],
                },
                "svc-b": {
                    "labels": {"oida.group": "test"},
                    "profiles": ["shared-profile"],
                },
            }
        }
        with patch.object(dev, "_get_compose_config", return_value=config):
            with patch.object(dev, "_wait_service_healthy", return_value=True):
                result = dev._up_proto_impl("test")

        assert result == 0
        up_call = None
        for c in mock_run.call_args_list:
            args = c[0][0]
            if "up" in args:
                up_call = args
                break
        assert up_call is not None
        # Count occurrences of --profile
        profile_count = up_call.count("--profile")
        assert profile_count == 1, f"Expected 1 --profile but got {profile_count}: {up_call}"

    def test_up_proto_exact_service_name_starts_only_that_service(self, mock_run):
        """`up <service>` falls back to an exact compose service name and starts
        only that container, not its group siblings."""
        config = {
            "services": {
                "hl7-mock": {"labels": {"oida.group": "hl7"}, "profiles": []},
                "hl7-mirth": {"labels": {"oida.group": "hl7"}, "profiles": []},
            }
        }
        with patch.object(dev, "_get_compose_config", return_value=config):
            with patch.object(dev, "_wait_service_healthy", return_value=True):
                result = dev._up_proto_impl("hl7-mock")

        assert result == 0
        up_call = None
        for c in mock_run.call_args_list:
            args = c[0][0]
            if "up" in args:
                up_call = args
                break
        assert up_call is not None
        assert "hl7-mock" in up_call
        # The group sibling must NOT be started.
        assert "hl7-mirth" not in up_call

    def test_up_proto_group_wins_over_service_name(self, mock_run):
        """When an arg matches a group, the group is used even if it also happens
        to be a service key - group resolution takes precedence."""
        config = {
            "services": {
                # A service literally named "hl7" that is itself in group "hl7",
                # plus a sibling. Resolving group "hl7" must return both.
                "hl7": {"labels": {"oida.group": "hl7"}, "profiles": []},
                "hl7-mirth": {"labels": {"oida.group": "hl7"}, "profiles": []},
            }
        }
        with patch.object(dev, "_get_compose_config", return_value=config):
            with patch.object(dev, "_wait_service_healthy", return_value=True):
                result = dev._up_proto_impl("hl7")

        assert result == 0
        up_call = None
        for c in mock_run.call_args_list:
            args = c[0][0]
            if "up" in args:
                up_call = args
                break
        assert up_call is not None
        # Group match => both members started, not just the same-named service.
        assert "hl7" in up_call
        assert "hl7-mirth" in up_call


# ---------------------------------------------------------------------------
# clean command Tests
# ---------------------------------------------------------------------------


class TestCleanCommand:
    """Test clean command constructs correct docker compose args."""

    def test_clean_calls_down_with_volumes_and_rmi(self, mock_run):
        _seed_profiles(["--profile", "vuln-services", "--profile", "profinet"])
        dev.cmd_clean(SimpleNamespace(command="clean"))
        down_calls = [c[0][0] for c in mock_run.call_args_list if "down" in c[0][0]]
        assert len(down_calls) == 1
        call_args = down_calls[0]
        assert "--profile" in call_args
        assert "vuln-services" in call_args
        assert "profinet" in call_args
        assert "-v" in call_args
        assert "--rmi" in call_args
        assert "local" in call_args

    def test_clean_does_not_raise_on_failure(self, mock_run):
        """Clean should not raise even if docker compose fails."""
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr=""
        )
        # Should not raise
        result = dev.cmd_clean(SimpleNamespace(command="clean"))
        assert result == 0

    def test_clean_removes_logs_directory(self, mock_run):
        """Clean should call shutil.rmtree on logs directory if it exists."""
        mock_path = MagicMock(spec=Path)
        mock_path.exists.return_value = True

        with patch.object(dev, "PROJECT_ROOT", MagicMock()):
            dev.PROJECT_ROOT.__truediv__ = MagicMock()
            logs_path = MagicMock(spec=Path)
            logs_path.exists.return_value = True

            # Chain: PROJECT_ROOT / "docker" / "logs"
            docker_path = MagicMock(spec=Path)
            dev.PROJECT_ROOT.__truediv__.return_value = docker_path
            docker_path.__truediv__ = MagicMock(return_value=logs_path)

            with patch("oida.mocks.manager.shutil.rmtree") as mock_rmtree:
                dev.cmd_clean(SimpleNamespace(command="clean"))

            mock_rmtree.assert_called_once_with(logs_path, ignore_errors=True)
            logs_path.mkdir.assert_called_once_with(exist_ok=True)


# ---------------------------------------------------------------------------
# down command Tests
# ---------------------------------------------------------------------------


class TestDownCommand:
    def test_down_uses_all_compose_files(self, mock_run, capsys):
        # Seeded cache stands in for successful `config --profiles` discovery
        # (the mocked subprocess can't answer it meaningfully).
        _seed_profiles(["--profile", "vuln-services", "--profile", "can"])
        dev.cmd_down(SimpleNamespace(command="down"))
        down_calls = [c[0][0] for c in mock_run.call_args_list if "down" in c[0][0]]
        assert len(down_calls) == 1
        call_args = down_calls[0]
        assert dev.COMPOSE_CORE in call_args
        assert dev.COMPOSE_CVE in call_args
        # Gated containers (can/profinet/...) only stop when their profile is
        # active on the down command - all discovered profiles must be there.
        assert "--profile" in call_args
        assert "vuln-services" in call_args
        assert "can" in call_args
        captured = capsys.readouterr()
        assert "Services stopped" in captured.out


# ---------------------------------------------------------------------------
# restart command Tests
# ---------------------------------------------------------------------------


class TestRestartCommand:
    def test_restart_calls_compose_restart(self, mock_run):
        _seed_profiles(["--profile", "vuln-services"])
        with patch.object(dev, "wait_healthy", return_value=True):
            result = dev.cmd_restart(SimpleNamespace(command="restart"))
        assert result == 0
        restart_calls = [c[0][0] for c in mock_run.call_args_list if "restart" in c[0][0]]
        assert len(restart_calls) == 1
        assert "--profile" in restart_calls[0]


# ---------------------------------------------------------------------------
# up-cve command Tests
# ---------------------------------------------------------------------------


class TestComposeFailureExit:
    """M4: a failing compose call ends in a message and exit 1, not a traceback."""

    def test_failed_down_returns_1_with_message(self, capsys):
        def run_side_effect(cmd, **kwargs):
            if "down" in cmd:
                if kwargs.get("check"):
                    raise subprocess.CalledProcessError(1, cmd)
                return subprocess.CompletedProcess(args=cmd, returncode=1)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

        with patch.object(dev, "_check_docker", return_value=True):
            with patch.object(dev, "_check_compose_file", return_value=True):
                with patch("subprocess.run", side_effect=run_side_effect):
                    rc = dev.main(["down"])
        assert rc == 1
        out = capsys.readouterr().out
        assert "Command failed (exit 1)" in out
        assert "down" in out


class TestUpCveCommand:
    SMTP_CONFIG = {
        "services": {
            "smtp-cve-a": {"profiles": ["vuln-services", "vuln-smtp"]},
            "smtp-cve-b": {"profiles": ["vuln-services", "vuln-smtp"]},
        }
    }

    def test_up_cve_uses_profile(self, mock_run, capsys):
        with patch.object(dev, "_get_compose_config", return_value=self.SMTP_CONFIG):
            with patch.object(dev, "_pull"):
                with patch.object(dev, "_wait_service_healthy", return_value=True):
                    rc = dev.cmd_up_cve(SimpleNamespace(proto="smtp"))
        assert rc == 0
        call_args = mock_run.call_args_list[0][0][0]
        assert "--profile" in call_args
        assert "vuln-smtp" in call_args
        assert "up" in call_args
        captured = capsys.readouterr()
        assert "vuln-smtp" in captured.out

    def test_unknown_profile_exits_non_zero_without_up(self, mock_run, capsys):
        """M2: `up-cve bogus` must fail instead of starting nothing and exiting 0."""
        _seed_profiles(["--profile", "vuln-services", "--profile", "vuln-smtp"])
        with patch.object(dev, "_get_compose_config", return_value=self.SMTP_CONFIG):
            with patch.object(dev, "_pull") as pull:
                rc = dev.cmd_up_cve(SimpleNamespace(proto="bogus"))
        assert rc == 1
        pull.assert_not_called()
        assert not any("up" in c[0][0] for c in mock_run.call_args_list)
        out = capsys.readouterr().out
        assert "vuln-bogus" in out
        assert "smtp" in out

    def test_unhealthy_cve_service_exits_non_zero(self, mock_run, capsys):
        """M2: up-cve waits for its services and fails on an unhealthy one."""
        with patch.object(dev, "_get_compose_config", return_value=self.SMTP_CONFIG):
            with patch.object(dev, "_pull"):
                with patch.object(
                    dev,
                    "_wait_service_healthy",
                    side_effect=lambda svc, *a, **k: svc != "smtp-cve-b",
                ):
                    rc = dev.cmd_up_cve(SimpleNamespace(proto="smtp"))
        assert rc == 1
        assert "smtp-cve-b (not healthy)" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# groups command + data-driven `up <group>` Tests
# ---------------------------------------------------------------------------


class TestGroupsCommand:
    """`groups` lists oida.group values; `up <group>` spans core + CVE members."""

    def test_all_groups_helper_ignores_unlabeled(self):
        config = {
            "services": {
                "a": {"labels": {"oida.group": "x"}},
                "b": {"labels": {"oida.group": "y"}},
                "c": {"labels": {}},  # no oida.group -> ignored
            }
        }
        assert dev._all_groups(config) == {"x", "y"}

    def test_groups_lists_distinct_groups(self, capsys):
        core = {
            "services": {
                "modbus-mock": {"labels": {"oida.group": "modbus"}},
                "hart-mock": {"labels": {"oida.group": "hart"}},
            }
        }
        full = {
            "services": {
                "modbus-mock": {"labels": {"oida.group": "modbus"}},
                "modbus-cve-x": {"labels": {"oida.group": "modbus"}},
                "hart-mock": {"labels": {"oida.group": "hart"}},
                "dns-cve-x": {"labels": {"oida.group": "dns"}},  # CVE-only group
            }
        }
        # cmd_groups reads core then full
        with patch.object(dev, "_get_compose_config", side_effect=[core, full]):
            rc = dev.cmd_groups(SimpleNamespace())
        assert rc == 0
        out = capsys.readouterr().out
        assert "modbus" in out and "hart" in out
        assert "dns" in out  # CVE-only group is surfaced
        assert "core + 1 cve" in out  # modbus shows the union split

    def test_groups_empty_returns_1(self, capsys):
        with patch.object(dev, "_get_compose_config", side_effect=[{}, {}]):
            rc = dev.cmd_groups(SimpleNamespace())
        assert rc == 1

    def test_full_profile_args_enables_gated_groups(self):
        """Live docker: every profile-gated core group must resolve.

        Regression for the can/profinet/ethercat invisibility: compose omits
        profile-gated services from `config` output, so group resolution
        reading with only vuln-services silently hid whole protocols. If
        docker is unavailable the pre-fix behavior (no --profile args) is
        the documented degradation, so skip instead of fail.
        """
        try:
            args = dev._full_profile_args(dev._core_args())
        except FileNotFoundError:
            pytest.skip("docker not available")
        gated = {"can", "canopen", "ethercat", "goose-l2", "profinet"}
        discovered = {args[i + 1] for i in range(0, len(args), 2)}
        assert gated <= discovered, (
            f"profile-gated groups missing from discovery: {gated - discovered}"
        )

    def test_every_compose_group_is_a_valid_up_arg(self, capsys):
        """Live docker: `groups` output must span every oida.group label.

        Pins the contract end to end: a group label added to compose.yml
        without a manager change still shows up as a valid `up` arg.
        """
        import re

        try:
            rc = dev.cmd_groups(SimpleNamespace())
        except FileNotFoundError:
            pytest.skip("docker not available")
        assert rc == 0
        listed = set(re.findall(r"^\s+(\S+)\s+\d+", capsys.readouterr().out, re.MULTILINE))
        labels = set()
        for compose in (dev.COMPOSE_CORE, dev.COMPOSE_CVE):
            text = open(compose, encoding="utf-8").read()  # noqa: SIM115
            # map-style (core file): oida.group: "smtp"
            # list-style (cve file): - "oida.group=smtp"
            labels |= set(re.findall(r'oida\.group:\s*"?([a-z0-9-]+)', text))
            labels |= set(re.findall(r"oida\.group=([a-z0-9-]+)", text))
        assert labels <= listed, (
            f"groups with labels but not listed by cmd_groups: {labels - listed}"
        )

    def test_up_group_spans_both_compose_files(self, mock_run, capsys):
        """_up_proto_impl must read config with BOTH -f files + vuln-services profile.

        CVE members are excluded from the up unless with_cve=True."""
        seen = []

        def fake_config(compose_args):
            seen.append(compose_args)
            return {
                "services": {
                    "modbus-mock": {
                        "labels": {
                            "oida.group": "modbus",
                            "oida.ports": "502",
                            "oida.description": "core",
                        },
                        "profiles": [],
                    },
                    "modbus-cve-x": {
                        "labels": {
                            "oida.group": "modbus",
                            "oida.cve": "CVE-2024-10918",
                            "oida.ports": "5022",
                            "oida.description": "cve",
                        },
                        "profiles": ["vuln-services", "vuln-modbus"],
                    },
                }
            }

        with patch.object(dev, "_get_compose_config", side_effect=fake_config):
            with patch.object(dev, "_wait_service_healthy", return_value=True):
                rc = dev._up_proto_impl("modbus")
        assert rc == 0
        # config read spans both compose files with the CVE umbrella profile
        first_args = seen[0]
        assert dev.COMPOSE_CORE in first_args
        assert dev.COMPOSE_CVE in first_args
        assert "--profile" in first_args and "vuln-services" in first_args
        up_call = next(c[0][0] for c in mock_run.call_args_list if "up" in c[0][0])
        # core member started; CVE member skipped by default
        assert "modbus-mock" in up_call
        assert "modbus-cve-x" not in up_call
        assert "Skipping 1 CVE service" in capsys.readouterr().out

    def test_up_group_with_cve_includes_cve_members(self, mock_run, capsys):
        """with_cve=True opts back into the CVE members of the group."""
        config = {
            "services": {
                "modbus-mock": {
                    "labels": {"oida.group": "modbus", "oida.description": "core"},
                    "profiles": [],
                },
                "modbus-cve-x": {
                    "labels": {
                        "oida.group": "modbus",
                        "oida.cve": "CVE-2024-10918",
                        "oida.description": "cve",
                    },
                    "profiles": ["vuln-modbus"],
                },
            }
        }
        with patch.object(dev, "_get_compose_config", return_value=config):
            with patch.object(dev, "_wait_service_healthy", return_value=True):
                rc = dev._up_proto_impl("modbus", with_cve=True)
        assert rc == 0
        up_call = next(c[0][0] for c in mock_run.call_args_list if "up" in c[0][0])
        assert "modbus-mock" in up_call and "modbus-cve-x" in up_call
        # the CVE member's vuln-modbus profile was collected for `up`
        assert "vuln-modbus" in up_call
        assert "Skipping" not in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Color Output Tests
# ---------------------------------------------------------------------------


class TestColorOutput:
    """Test ANSI color constants and formatted output."""

    @pytest.mark.smoke
    def test_color_constants_defined(self):
        # These might be empty strings if NO_COLOR is set in the test environment
        # Just verify they exist
        assert hasattr(dev, "BOLD")
        assert hasattr(dev, "DIM")
        assert hasattr(dev, "CYAN")
        assert hasattr(dev, "BLUE")
        assert hasattr(dev, "GREEN")
        assert hasattr(dev, "RED")
        assert hasattr(dev, "YELLOW")
        assert hasattr(dev, "RST")

    def test_no_color_env_disables_colors(self):
        """#8: NO_COLOR env var should disable all color codes."""
        import importlib

        old_env = os.environ.get("NO_COLOR")
        try:
            os.environ["NO_COLOR"] = "1"
            # Reload the module to re-evaluate the color constants
            importlib.reload(dev)
            assert dev.BOLD == ""
            assert dev.DIM == ""
            assert dev.RED == ""
            assert dev.GREEN == ""
            assert dev.YELLOW == ""
            assert dev.CYAN == ""
            assert dev.BLUE == ""
            assert dev.RST == ""
        finally:
            if old_env is None:
                os.environ.pop("NO_COLOR", None)
            else:
                os.environ["NO_COLOR"] = old_env
            # Reload to restore original state
            importlib.reload(dev)


# ---------------------------------------------------------------------------
# main() / Dispatch Tests
# ---------------------------------------------------------------------------


class TestMain:
    """Test main() entry point and dispatch."""

    def test_no_args_returns_0(self, capsys):
        result = dev.main([])
        assert result == 0

    def test_unknown_command_returns_1(self, capsys):
        """Argparse should error on unknown subcommand."""
        with pytest.raises(SystemExit):
            dev.main(["nonexistent-command"])

    def test_dispatches_to_handler(self, mock_run):
        with patch.object(dev, "wait_healthy", return_value=True):
            with patch.object(dev, "_check_docker", return_value=True):
                with patch.object(dev, "_check_compose_file", return_value=True):
                    result = dev.main(["up", "core"])
        assert result == 0
        mock_run.assert_called()

    def test_status_dispatch(self, mock_run, capsys):
        with patch.object(dev, "_check_docker", return_value=True):
            with patch.object(dev, "_check_compose_file", return_value=True):
                result = dev.main(["status"])
        assert result == 0

    def test_build_dispatch(self, mock_run):
        with patch.object(dev, "_check_docker", return_value=True):
            with patch.object(dev, "_check_compose_file", return_value=True):
                result = dev.main(["build"])
        assert result == 0
        call_args = mock_run.call_args_list[0][0][0]
        assert "build" in call_args

    def test_handler_nonzero_return_propagates(self, mock_run):
        """#3 (test gap): Non-zero return from handler propagates through main()."""
        with patch.object(dev, "wait_healthy", return_value=False):
            with patch.object(dev, "_check_docker", return_value=True):
                with patch.object(dev, "_check_compose_file", return_value=True):
                    result = dev.main(["up", "core"])
        assert result == 1

    def test_docker_not_available(self, capsys):
        """#9: If Docker is not available, main() returns 1."""
        with patch.object(dev, "_check_docker", return_value=False):
            result = dev.main(["status"])
        assert result == 1

    def test_compose_file_missing(self, capsys):
        """#10: If compose file is missing, main() returns 1."""
        with patch.object(dev, "_check_docker", return_value=True):
            with patch.object(dev, "_check_compose_file", return_value=False):
                result = dev.main(["status"])
        assert result == 1


# ---------------------------------------------------------------------------
# Docker pre-flight check Tests
# ---------------------------------------------------------------------------


class TestCheckDocker:
    """Test _check_docker pre-flight function."""

    def test_docker_available(self):
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(args=[], returncode=0)
            result = dev._check_docker()
        assert result is True

    def test_docker_not_running(self, capsys):
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(args=[], returncode=1)
            result = dev._check_docker()
        assert result is False
        captured = capsys.readouterr()
        assert "Docker is not available" in captured.out

    def test_docker_not_installed(self, capsys):
        with patch("subprocess.run", side_effect=FileNotFoundError("docker")):
            result = dev._check_docker()
        assert result is False
        captured = capsys.readouterr()
        assert "Docker is not installed" in captured.out


# ---------------------------------------------------------------------------
# _check_compose_file Tests
# ---------------------------------------------------------------------------


class TestCheckComposeFile:
    """Test _check_compose_file."""

    def test_compose_file_exists(self):
        with patch("oida.mocks.manager.Path.exists", return_value=True):
            result = dev._check_compose_file()
        assert result is True

    def test_compose_file_missing(self, capsys):
        with patch("oida.mocks.manager.Path.exists", return_value=False):
            result = dev._check_compose_file()
        assert result is False
        captured = capsys.readouterr()
        assert "Compose file not found" in captured.out


# ---------------------------------------------------------------------------
# cmd_build Tests
# ---------------------------------------------------------------------------


class TestBuildCommand:
    """Test cmd_build including unknown stack."""

    def test_build_core_uses_core_file(self, mock_run):
        dev.cmd_build(SimpleNamespace(stack="core"))
        call_args = mock_run.call_args_list[0][0][0]
        assert dev.COMPOSE_CORE in call_args
        assert dev.COMPOSE_CVE not in call_args

    def test_build_cve_uses_both_files(self, mock_run):
        dev.cmd_build(SimpleNamespace(stack="cve"))
        call_args = mock_run.call_args_list[0][0][0]
        assert dev.COMPOSE_CORE in call_args
        assert dev.COMPOSE_CVE in call_args

    def test_build_unknown_stack_returns_error(self, mock_run, capsys):
        """#15: Unknown stack should print error and return 1."""
        result = dev.cmd_build(SimpleNamespace(stack="foobar"))
        assert result == 1
        captured = capsys.readouterr()
        assert "Unknown stack" in captured.out
        assert "foobar" in captured.out
        mock_run.assert_not_called()


# ---------------------------------------------------------------------------
# _get_compose_config Tests
# ---------------------------------------------------------------------------


class TestGetComposeConfig:
    """Test _get_compose_config including JSON parse errors."""

    def test_returns_dict(self):
        config_json = json.dumps({"services": {"test": {}}})

        def run_side_effect(cmd, **kwargs):
            return subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout=config_json, stderr=""
            )

        with patch("subprocess.run", side_effect=run_side_effect):
            config = dev._get_compose_config(["-f", "compose.yml"])
        assert config == {"services": {"test": {}}}

    def test_returns_empty_on_failure(self):
        def run_side_effect(cmd, **kwargs):
            return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="error")

        with patch("subprocess.run", side_effect=run_side_effect):
            config = dev._get_compose_config(["-f", "compose.yml"])
        assert config == {}

    def test_returns_empty_on_json_parse_error(self):
        """#5 (test gap): Invalid JSON should return empty dict, not raise."""

        def run_side_effect(cmd, **kwargs):
            return subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout="not valid json {{{", stderr=""
            )

        with patch("subprocess.run", side_effect=run_side_effect):
            config = dev._get_compose_config(["-f", "compose.yml"])
        assert config == {}


# ---------------------------------------------------------------------------
# Constants / Configuration Tests
# ---------------------------------------------------------------------------


@pytest.mark.smoke
class TestConstants:
    """Test that project constants are correct."""

    def test_compose_dir_exists(self):
        assert dev.COMPOSE_DIR.exists()

    def test_compose_core_path(self):
        assert dev.COMPOSE_CORE.endswith("docker/mocks/compose.yml")

    def test_compose_cve_path(self):
        assert dev.COMPOSE_CVE.endswith("docker/mocks/compose.cve.yml")

    def test_project_root(self):
        # In a checkout PROJECT_ROOT is the repo root; in a pip install it
        # falls back to the package dir. Either way it must exist.
        assert dev.PROJECT_ROOT.exists()

    def test_mock_host_default(self):
        # Unless MOCK_HOST is set in env, should default to 127.0.0.1
        assert dev.MOCK_HOST in ("127.0.0.1", os.environ.get("MOCK_HOST", "127.0.0.1"))

    def test_package_mode_pins_project_directory(self):
        """Package mode (pip, no repo) must pin --project-directory at the
        package dir so ./assets/... mounts resolve into the shipped tree.

        This is the pip `up` regression guard: without the pin the project
        dir defaults to the dir of the first -f file (oida/mocks/compose/),
        one level below oida/mocks/assets/ where the mounts actually live.
        """
        if dev.COMPOSE_DIR != dev.PACKAGE_COMPOSE_DIR:
            pytest.skip("not package mode (repo checkout or OIDA_MOCKS_DIR)")
        args = dev._core_args()
        assert "--project-directory" in args
        pinned = args[args.index("--project-directory") + 1]
        assert Path(pinned) == dev.MODULE_DIR
        # The mounts it exists to serve must resolve to real entries.
        assert (Path(pinned) / "assets").is_dir()

    def test_repo_mode_leaves_project_directory_implicit(self):
        """Repo/OIDA_MOCKS_DIR modes keep compose's default resolution:
        their compose files sit in the dir the ./ mounts are relative to."""
        if dev.COMPOSE_DIR == dev.PACKAGE_COMPOSE_DIR:
            pytest.skip("package mode")
        assert dev._project_dir_args() == []

    def test_timeouts_are_positive(self):
        assert dev.WAIT_HEALTHY_TIMEOUT > 0
        assert dev.WAIT_HEALTHY_INTERVAL > 0
        assert dev.PORT_CHECK_TIMEOUT > 0


# ---------------------------------------------------------------------------
# Repo-root services.py shim
# ---------------------------------------------------------------------------

_REPO = Path(__file__).resolve().parents[2]
_SHIM = _REPO / "services.py"


def _run_shim(*argv: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    """Run the shim with a bare stdlib interpreter.

    ``-I`` drops PYTHONPATH/user site and ``-S`` drops site-packages, so the
    installed (or editable) ``oida`` and every third-party dep are invisible:
    the fresh-clone-without-``uv sync`` situation the shim must survive.
    """
    return subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-S", str(_SHIM), *argv],
        cwd=cwd,
        env={"PATH": os.environ.get("PATH", ""), "NO_COLOR": "1"},
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.skipif(not _SHIM.exists(), reason="repo checkout only")
class TestRepoShim:
    def test_help_runs_without_installed_package(self, tmp_path):
        res = _run_shim("--help", cwd=tmp_path)
        assert res.returncode == 0, res.stderr
        assert "usage:" in res.stdout
        assert "stale" in res.stdout

    def test_repo_root_ignores_cwd(self, tmp_path):
        """`cd /tmp && python <repo>/services.py ...` must still run against
        the checkout, not silently fall into package mode."""
        code = (
            "import sys; sys.path.insert(0, sys.argv[1]);"
            "import oida.mocks.manager as m; print(m._REPO_ROOT); print(m.COMPOSE_DIR)"
        )
        res = subprocess.run(  # noqa: S603
            [sys.executable, "-I", "-S", "-c", code, str(_REPO / "src")],
            cwd=tmp_path,
            env={"PATH": os.environ.get("PATH", "")},
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert res.returncode == 0, res.stderr
        root, compose_dir = res.stdout.splitlines()
        assert Path(root) == _REPO
        assert Path(compose_dir) == _REPO / "docker" / "mocks"

    def test_find_repo_root_keys_on_module_location(self, tmp_path):
        repo = tmp_path / "repo"
        (repo / "docker" / "mocks").mkdir(parents=True)
        (repo / "docker" / "mocks" / "compose.yml").write_text("services: {}\n")
        assert dev._find_repo_root(repo / "src" / "oida" / "mocks") == repo
        site = tmp_path / "venv" / "lib" / "site-packages" / "oida" / "mocks"
        assert dev._find_repo_root(site) is None

    def test_git_runs_against_project_root(self, monkeypatch):
        """git calls pin -C PROJECT_ROOT so relpaths resolve from any CWD."""
        seen = []

        def fake_run(cmd, **kw):
            seen.append(cmd)
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(dev, "_run", fake_run)
        dev._dirty_contexts([str(dev.PROJECT_ROOT / "docker/mocks/services/knx")])
        dev._context_is_dirty(str(dev.PROJECT_ROOT / "docker/mocks/services/knx"))
        assert seen and all(c[:3] == ["git", "-C", str(dev.PROJECT_ROOT)] for c in seen)

    def test_lazy_package_exports_still_resolve(self):
        import oida
        from oida.utils.base_scanner import BaseScanner

        assert oida.BaseScanner is BaseScanner
        with pytest.raises(AttributeError):
            oida.NoSuchThing  # noqa: B018


# ---------------------------------------------------------------------------
# Helper function Tests
# ---------------------------------------------------------------------------


@pytest.mark.smoke
class TestHelpers:
    """Test internal helper functions."""

    def test_compose_cmd_builds_list(self):
        result = dev._compose_cmd("-f", "file.yml", "up", "-d")
        assert result == ["docker", "compose", "-f", "file.yml", "up", "-d"]

    def test_core_args(self):
        args = dev._core_args()
        assert args == ["-f", dev.COMPOSE_CORE, *dev._project_dir_args()]

    def test_all_args(self):
        args = dev._all_args()
        assert args == ["-f", dev.COMPOSE_CORE, "-f", dev.COMPOSE_CVE, *dev._project_dir_args()]


# ---------------------------------------------------------------------------
# Edge case / Error handling Tests
# ---------------------------------------------------------------------------


class TestErrorHandling:
    """Test error scenarios and edge cases."""

    def test_logs_with_service_appends_to_cmd(self, mock_run):
        _seed_profiles(["--profile", "can"])
        dev.cmd_logs(SimpleNamespace(service=["modbus-mock"]))
        logs_calls = [c[0][0] for c in mock_run.call_args_list if "logs" in c[0][0]]
        assert len(logs_calls) == 1
        assert "modbus-mock" in logs_calls[0]
        assert "--profile" in logs_calls[0]  # gated services' logs need it

    def test_logs_without_service(self, mock_run):
        _seed_profiles([])
        dev.cmd_logs(SimpleNamespace(service=[]))
        logs_calls = [c[0][0] for c in mock_run.call_args_list if "logs" in c[0][0]]
        assert len(logs_calls) == 1
        call_args = logs_calls[0]
        assert "logs" in call_args
        # Should not have any service names at the end
        assert call_args[-1] == "--tail=100"

    def test_status_handles_no_containers(self, mock_run, capsys):
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr=""
        )
        result = dev.cmd_status(SimpleNamespace(command="status"))
        assert result == 0
        captured = capsys.readouterr()
        assert "No containers found" in captured.out


# ---------------------------------------------------------------------------
# COMMAND_DISPATCH type annotation test
# ---------------------------------------------------------------------------


@pytest.mark.smoke
class TestCommandDispatch:
    """Test COMMAND_DISPATCH type annotation and completeness."""

    def test_dispatch_values_are_callable(self):
        """#11: All dispatch values should be callable."""
        for name, handler in dev.COMMAND_DISPATCH.items():
            assert callable(handler), f"Handler for '{name}' is not callable"

    def test_dispatch_matches_parser_subcommands(self):
        """Dispatch keys must exactly match the parser's registered subcommands."""
        parser = dev.build_parser()
        subparsers_action = next(
            a for a in parser._subparsers._actions if hasattr(a, "_parser_class")
        )
        registered = set(subparsers_action.choices.keys())
        assert registered == set(dev.COMMAND_DISPATCH.keys())

    def test_groups_command_dispatched(self):
        assert dev.COMMAND_DISPATCH.get("groups") is dev.cmd_groups
