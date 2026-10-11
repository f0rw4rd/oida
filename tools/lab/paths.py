"""Where the lab clone, the config and the key live."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_NAME = "lab.yaml.enc"
DEFAULT_KEY_FILE = Path("~/.config/oida/lab.key")


def lab_dir() -> Path:
    """The oida-lab clone: $OIDA_LAB_DIR, else ``lab/`` in the MAIN checkout.

    Resolving through git's common dir means a worktree under
    .claude/worktrees/ uses the one real clone instead of needing its own.
    """
    env = os.environ.get("OIDA_LAB_DIR")
    if env:
        return Path(env).expanduser()
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return REPO_ROOT / "lab"
    return Path(out).parent / "lab"


def config_path() -> Path:
    return lab_dir() / CONFIG_NAME


def key_file() -> Path:
    return Path(os.environ.get("OIDA_LAB_KEY_FILE") or DEFAULT_KEY_FILE).expanduser()
