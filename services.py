#!/usr/bin/env python3
"""Shim for the repo-root service manager entry point.

The implementation lives in the installed package (``oida.mocks.manager``) so
pip users get it without a repo clone; this file keeps the dev flow
(``python services.py up core``, CI) working unchanged.
"""

from oida.mocks.manager import main

if __name__ == "__main__":
    raise SystemExit(main())
