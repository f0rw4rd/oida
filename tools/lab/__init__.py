"""Maintainer-only physical lab tooling. Not part of the shipped package.

The lab config lives in a private repo (oida-lab) cloned into ``<repo>/lab/``
(gitignored here) and is encrypted with a single Fernet key kept outside both
repos. See tools/lab/README.md.
"""


class LabError(Exception):
    """A lab tooling failure with a message meant for the maintainer."""
