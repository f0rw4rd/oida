"""Maintainer-only physical lab tooling. Not part of the shipped package.

The lab config lives in a private repo (oida-lab) cloned into ``<repo>/lab/``
(gitignored here) and is encrypted with a single Fernet key kept outside both
repos. See tools/lab/README.md.

Tests use the facade::

    from tools.lab import Lab
    m241 = Lab.load().device("m241")
    host, port = m241.target("codesys")
"""

from tools.lab.errors import LabError
from tools.lab.lab import Device, Lab

__all__ = ["Device", "Lab", "LabError"]
