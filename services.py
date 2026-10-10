#!/usr/bin/env python3
"""Shim for the repo-root service manager entry point.

The implementation lives in the installed package (``oida.mocks.manager``) so
pip users get it without a repo clone; this file keeps the dev flow
(``python services.py up core``, CI) working unchanged.

The manager is stdlib-only, so a fresh clone runs it with a bare interpreter
(no ``uv sync``/``pip install``): put this checkout's ``src/`` first on the
path so the import resolves to the code next to this file, not to whatever
(or nothing) is installed in the active environment.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from oida.mocks.manager import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
