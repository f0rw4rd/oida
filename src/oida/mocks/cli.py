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
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="""
Manage the mock ICS services used for testing (docker compose based).

In a repo checkout the same commands are available as `python services.py`.

Commands:
  up [core|cve|all|<group>|<service>]  Start mock services
  down                                 Stop mock services
  status [filter] [-v]                 Health overview
  logs [service...]                    Follow logs
  list                                 List all services from compose labels
  groups                               List valid `up <group>` args
  ports                                Show host port allocations
  clean                                Remove containers, volumes, images

Examples:
  oida mocks up core
  oida mocks status
  oida mocks up-cve modbus
  oida mocks down
""",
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
    return _manager_main(getattr(args, "mock_args", None) or [], prog="oida mocks")
