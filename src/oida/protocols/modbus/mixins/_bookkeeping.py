"""Shared success-bookkeeping helper for the Modbus mixins."""

from __future__ import annotations


def stamp_failure(runner, message: str) -> None:
    """Mark the scan failed so ``run()`` does not map ``success=None -> True``.

    Keeps the first error already recorded (the root cause) and only fills
    ``error`` when it is empty.
    """
    runner.results["success"] = False
    if not runner.results.get("error"):
        runner.results["error"] = message.strip()
