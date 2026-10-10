"""Shared confirmation gate for destructive / live-write ICS operations.

Both the Layer-2 ``connection`` base (``oida.connection``) and the Layer-1
``BaseScanner`` base (``oida.utils.base_scanner``) mix this in, so *every*
scanner - CLI-dispatched or used as a library - reaches for the same
``require_confirm()`` idiom before actuating a dangerous action.

The framework adds ``--confirm`` and the per-protocol dangerous flags centrally
via ``proto_args_factory``; every gated help string promises
"(requires --confirm)". This mixin enforces that promise with one standard
check plus a standard failure log.
"""

from typing import Any, Optional


class ConfirmGateMixin:
    """Provides the canonical ``require_confirm`` gate.

    Consumers must expose ``self.args`` (argparse ``Namespace``, a dict, or the
    ``_ArgsBridge`` used by Layer-1 scanners) and ``self.logger`` (an
    ``ics_logger`` with a ``.fail()`` method).
    """

    args: Any
    logger: Any

    def _confirm_flag(self) -> bool:
        """Read the ``confirm`` flag regardless of how ``args`` is shaped.

        The CLI passes an argparse ``Namespace`` and Layer-1 scanners may hold
        the dash-normalizing ``_ArgsBridge`` - both support attribute access, so
        that is the primary path. A plain ``dict`` (Layer-1 library usage) is
        read via ``.get``. Attribute access is tried first so an object that
        happens to expose a ``.get`` (e.g. a test ``MagicMock``) still reports
        the real flag rather than a truthy stand-in.
        """
        args = self.args
        if isinstance(args, dict):
            return bool(args.get("confirm", False))
        return bool(getattr(args, "confirm", False))

    def require_confirm(self, action_name: str, *, detail: Optional[str] = None) -> bool:
        """Canonical gate for destructive / live-write operations.

        This is the *single idiom* every protocol must use before actuating a
        dangerous action (write/control/start/stop/fuzz, etc.). A new gated
        action only needs::

            if not self.require_confirm("--write-value"):
                return

        When the default failure line is not specific enough - e.g. the action
        needs to spell out exactly which writes it can emit - pass ``detail``
        with the full message to log instead::

            if not self.require_confirm(
                "--raw-fc",
                detail="--raw-fc sends arbitrary function codes ... requires --confirm",
            ):
                return

        Args:
            action_name: Human-readable name of the gated action (e.g.
                ``"--write-value"``) used in the default failure message.
            detail: Optional full failure message that replaces the default
                (use when a richer safety explanation is warranted).

        Returns:
            True if ``--confirm`` was supplied and the action may proceed;
            False (after logging a standard failure line and stamping the
            refusal on the result) otherwise.
        """
        if self._confirm_flag():
            return True
        message = detail or f"{action_name} requires --confirm (dangerous operation)"
        self.logger.fail(message)
        self._stamp_refusal(message)
        return False

    def _stamp_refusal(self, reason: str) -> None:
        """Mark the scan result as refused, matching ``refuse_without_confirm``.

        Callers return right after a refusal; without this the result kept its
        optimistic ``success=None`` and ``run()`` reported the refused run as a
        success with exit code 0. A Layer-2 runner's envelope is stamped
        directly. A Layer-1 scanner has no envelope, so the refusal is noted
        on the shared logger and ``connection.run()`` applies it.
        """
        record = getattr(self.logger, "record_refusal", None)
        if callable(record):
            record(reason)
        stamp_refusal(getattr(self, "results", None), reason)


def stamp_refusal(results: Any, reason: str) -> None:
    """Stamp a refusal on a Layer-2 result envelope (no-op for anything else).

    ``success`` becomes False, ``error`` becomes "refused: <reason>" unless an
    earlier error is already set, and ``data["refused"]`` keeps the first
    refusal's reason.
    """
    if not isinstance(results, dict) or "success" not in results:
        return
    results["success"] = False
    if not results.get("error"):
        results["error"] = f"refused: {reason}"
    data = results.setdefault("data", {})
    if isinstance(data, dict):
        data.setdefault("refused", reason)
