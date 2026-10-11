"""Unit tests for the maintainer lab tool (tools/lab): store, config, CLI."""

import io
import stat
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
pytest.importorskip("yaml")

from tools.lab import LabError  # noqa: E402
from tools.lab.__main__ import EXAMPLE, main  # noqa: E402
from tools.lab.config import REDACTED, load, parse, redact, validate  # noqa: E402
from tools.lab.paths import lab_dir  # noqa: E402
from tools.lab.store import (  # noqa: E402
    TOKEN_PREFIX,
    encrypt,
    generate_key,
    load_key,
    read_encrypted,
    write_encrypted,
)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A scratch lab dir plus a fresh key, wired through the env overrides."""
    key_path = tmp_path / "keys" / "lab.key"
    generate_key(key_path)
    (tmp_path / "lab").mkdir()
    monkeypatch.setenv("OIDA_LAB_KEY_FILE", str(key_path))
    monkeypatch.setenv("OIDA_LAB_DIR", str(tmp_path / "lab"))
    monkeypatch.delenv("OIDA_LAB_KEY", raising=False)
    return tmp_path / "lab"


def _example():
    return parse(EXAMPLE.read_text())


def _editor(tmp_path, monkeypatch, body):
    """EDITOR that runs ``body`` (Python, file path in ``p``) on the temp file."""
    script = tmp_path / "editor.py"
    script.write_text(f"import sys, pathlib\np = pathlib.Path(sys.argv[1])\n{body}\n")
    monkeypatch.setenv("EDITOR", f"{sys.executable} {script}")
    monkeypatch.delenv("VISUAL", raising=False)


# --- store ---


def test_keygen_writes_0600_and_refuses_overwrite(tmp_path):
    path = tmp_path / "k" / "lab.key"
    generate_key(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    before = path.read_bytes()
    with pytest.raises(LabError, match="not overwriting"):
        generate_key(path)
    assert path.read_bytes() == before


def test_roundtrip_and_token_on_disk(lab):
    key = load_key()
    path = lab / "x.enc"
    write_encrypted(path, b"secret: 1\n", key)
    assert path.read_bytes().startswith(TOKEN_PREFIX)
    assert b"secret" not in path.read_bytes()
    assert read_encrypted(path, key) == b"secret: 1\n"


def test_wrong_key_is_a_lab_error(lab, tmp_path):
    path = lab / "x.enc"
    write_encrypted(path, b"a", load_key())
    other = tmp_path / "other.key"
    generate_key(other)
    with pytest.raises(LabError, match="wrong key"):
        read_encrypted(path, other.read_bytes().strip())


def test_plaintext_file_is_rejected(lab):
    path = lab / "x.enc"
    path.write_text("version: 1\n")
    with pytest.raises(LabError, match="not a Fernet token"):
        read_encrypted(path, load_key())


def test_key_readable_by_others_is_refused(lab, tmp_path):
    (tmp_path / "keys" / "lab.key").chmod(0o644)
    with pytest.raises(LabError, match="chmod 600"):
        load_key()


def test_env_key_wins_over_file(lab, monkeypatch, tmp_path):
    other = tmp_path / "other.key"
    generate_key(other)
    monkeypatch.setenv("OIDA_LAB_KEY", other.read_text())
    assert load_key() == other.read_bytes().strip()


def test_missing_key_names_the_path(tmp_path, monkeypatch):
    monkeypatch.delenv("OIDA_LAB_KEY", raising=False)
    monkeypatch.setenv("OIDA_LAB_KEY_FILE", str(tmp_path / "nope.key"))
    with pytest.raises(LabError, match="nope.key"):
        load_key()


# --- paths ---


def test_lab_dir_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("OIDA_LAB_DIR", str(tmp_path))
    assert lab_dir() == tmp_path


def test_lab_dir_defaults_to_main_checkout_lab(monkeypatch):
    monkeypatch.delenv("OIDA_LAB_DIR", raising=False)
    path = lab_dir()
    assert path.name == "lab"
    # The main checkout, never a worktree under .claude/worktrees/.
    assert ".claude" not in path.parts


# --- config ---


def test_example_is_valid():
    assert validate(_example()) == []


@pytest.mark.parametrize(
    "mutate, expected",
    [
        (lambda c: c.update(version=2), "version: must be 1"),
        (lambda c: c.update(extra=1), "extra: unknown top-level key"),
        (lambda c: c.update(default_power="nope"), "default_power: no power entry"),
        (lambda c: c["power"]["lab-main"].update(type="pdu"), "power.lab-main.type"),
        (lambda c: c.update(devices={}), "devices: required"),
        (lambda c: c["devices"]["m241"].pop("host"), "devices.m241.host: required"),
        (lambda c: c["devices"]["m241"].update(hots="x"), "devices.m241.hots: unknown key"),
        (
            lambda c: c["devices"]["m241"]["protocols"]["modbus"].update(port=70000),
            "devices.m241.protocols.modbus.port",
        ),
        (lambda c: c["devices"]["m241"].update(power="nope"), "devices.m241.power"),
        (lambda c: c["devices"]["m241"].update(health=["ping", "icmp"]), "devices.m241.health"),
        (lambda c: c["devices"]["m241"].update(boot_timeout=0), "devices.m241.boot_timeout"),
        (lambda c: c["devices"]["m241"].update(allow_write="yes"), "devices.m241.allow_write"),
    ],
)
def test_validate_reports_each_problem(mutate, expected):
    cfg = _example()
    mutate(cfg)
    assert any(expected in e for e in validate(cfg)), validate(cfg)


def test_redact_hides_secret_subtrees_only():
    out = redact(_example())
    assert out["power"]["lab-main"]["auth"] == REDACTED
    assert out["devices"]["m241"]["credentials"] == REDACTED
    assert out["devices"]["m241"]["host"] == "192.0.2.10"


def test_load_raises_with_all_errors(lab):
    write_encrypted(lab / "lab.yaml.enc", b"version: 3\n", load_key())
    with pytest.raises(LabError, match="version: must be 1") as exc:
        load()
    assert "devices: required" in str(exc.value)


# --- CLI ---


def test_edit_creates_from_example_then_saves_change(lab, tmp_path, monkeypatch):
    _editor(tmp_path, monkeypatch, "pass")
    assert main(["edit"]) == 0
    assert load()["devices"]["m241"]["host"] == "192.0.2.10"

    _editor(tmp_path, monkeypatch, "p.write_text(p.read_text().replace('192.0.2.10', '10.9.9.9'))")
    assert main(["edit"]) == 0
    assert load()["devices"]["m241"]["host"] == "10.9.9.9"


def test_edit_unchanged_does_not_rewrite(lab, tmp_path, monkeypatch):
    _editor(tmp_path, monkeypatch, "pass")
    main(["edit"])
    before = (lab / "lab.yaml.enc").read_bytes()
    assert main(["edit"]) == 0
    # Fernet tokens differ on every encryption, so equal bytes means no rewrite.
    assert (lab / "lab.yaml.enc").read_bytes() == before


def test_edit_invalid_saves_nothing(lab, tmp_path, monkeypatch, capsys):
    _editor(tmp_path, monkeypatch, "p.write_text('version: 9\\n')")
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    assert main(["edit"]) == 1
    assert not (lab / "lab.yaml.enc").exists()
    assert "version: must be 1" in capsys.readouterr().err


def test_edit_leaves_no_plaintext_behind(lab, tmp_path, monkeypatch):
    seen = tmp_path / "seen"
    _editor(tmp_path, monkeypatch, f"pathlib.Path({str(seen)!r}).write_text(str(p))")
    main(["edit"])
    assert not Path(seen.read_text()).exists()


def test_show_redacts_unless_reveal(lab, capsys):
    write_encrypted(lab / "lab.yaml.enc", EXAMPLE.read_bytes(), load_key())
    assert main(["show"]) == 0
    assert "change-me" not in capsys.readouterr().out
    assert main(["show", "--reveal"]) == 0
    assert "change-me" in capsys.readouterr().out


def test_cat_prints_plaintext(lab, monkeypatch):
    # capsysbinary can't be used: the autouse no_credential_leak holds capsys.
    out = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out))
    path = lab / "proj.enc"
    path.write_bytes(encrypt(b"\x00binary project\xff", load_key()))
    assert main(["cat", str(path)]) == 0
    assert out.getvalue() == b"\x00binary project\xff"


def test_errors_exit_1_with_message(lab, capsys):
    assert main(["validate"]) == 1
    assert "lab.yaml.enc does not exist" in capsys.readouterr().err
