"""`oida mocks` subcommand - forwards to the compose-based mock manager.

The argument definitions live in ``oida.mocks.manager.build_parser``; this
subparser only captures the trailing tokens (REMAINDER) so per-command help
(``oida mocks up -h``) is rendered by the manager's own parser and the two
never drift.
"""

import argparse

from oida.mocks.manager import main as _manager_main


def mocks_args(subparsers: argparse._SubParsersAction, parents: list) -> argparse.ArgumentParser:
    """Register the mocks subcommand and its pass-through arguments."""
    mocks_parser = subparsers.add_parser(
        "mocks",
        help="Manage the mock ICS services (docker compose)",
        # -h/--help belong to the manager: its parser has the real command
        # list. With the stub's own help, `oida mocks -h` printed this
        # stub's one-positional usage instead.
        add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="""
Manage the mock ICS services used for testing (docker compose based).

In a repo checkout the same commands are available as `python services.py`.

Run `oida mocks -h` for the authoritative command list and `oida mocks <command> -h`
for per-command options (both are rendered by the manager's own parser, so
they never drift from this description).

Examples:
  oida mocks up core
  oida mocks status
  oida mocks up-cve modbus
  oida mocks down
""",
    )
    # Captured, not acted on: REMAINDER cannot start with a dash, so a bare
    # leading -h needs its own slot; handle_mocks_command forwards it.
    mocks_parser.add_argument(
        "-h",
        "--help",
        dest="mock_help",
        action="store_true",
        help="Show the manager's command list",
    )
    mocks_parser.add_argument(
        "mock_args",
        nargs=argparse.REMAINDER,
        metavar="<command> [args...]",
        help="Manager command (run 'oida mocks -h' or 'oida mocks up -h' for details)",
    )
    return mocks_parser


def handle_mocks_command(args: argparse.Namespace) -> int:
    """Handle 'oida mocks ...' by delegating to the manager's main()."""
    argv = list(getattr(args, "mock_args", None) or [])
    if getattr(args, "mock_help", False):
        argv.insert(0, "-h")
    return _manager_main(argv, prog="oida mocks")
