"""
Argument parser definition for MTConnect protocol

This module registers MTConnect-specific command-line arguments using the
central proto_args_factory functions for standard option groups.
"""

from oida.utils.proto_args_factory import (
    create_protocol_parser,
    add_target_argument,
    add_network_options,
    add_dangerous_options,
    add_tls_options,
)


def proto_args(parser, parents):
    """Register MTConnect-specific arguments"""
    mtconnect_parser = create_protocol_parser(
        parser,
        name="mtconnect",
        help_text="MTConnect agent scanner (CNC data tap, read-only)",
        description="Scan MTConnect agents for device models, live production data, "
        "and unauthenticated data exposure. The agent side is read-only by "
        "specification - there is no write surface.",
        parents=parents,
        epilog="""
Examples:
  # Basic discovery (device model from /probe)
  oida mtconnect 192.168.1.50

  # Latest values of every data item
  oida mtconnect 192.168.1.50 --current

  # Last 100 observations (bounded /sample window)
  oida mtconnect 192.168.1.50 --sample -n 100

  # Asset inventory (tools, fixtures, programs)
  oida mtconnect 192.168.1.50 --assets

  # Non-default port / TLS agent
  oida mtconnect 192.168.1.50 --port 5001
  oida mtconnect agent.example.com --tls

  # Export results
  oida mtconnect 192.168.1.50 -o ./results -f json
""",
    )

    # Standard target argument
    add_target_argument(mtconnect_parser)

    # Network Options (port + timeout) - MTConnect agents default to 5000
    network = add_network_options(
        mtconnect_parser,
        default_port=5000,
        default_timeout=10,
        port_help="Agent port (default: 5000)",
        timeout_help="HTTP timeout in seconds (default: 10)",
    )
    # TLS group adds --tls + --tls-ca + --tls-insecure (no client certs:
    # MTConnect agents have no client-auth surface).
    add_tls_options(
        mtconnect_parser,
        include_cert=False,
        include_insecure=True,
    )

    # ============================================================================
    # Discovery Options
    # ============================================================================
    # The device model (/probe) is the always-on baseline of every scan - it
    # both proves the agent is real and feeds enum_host_info - so there is no
    # --probe flag; only the optional fetches get flags.
    discovery_group = mtconnect_parser.add_argument_group("Discovery Options")

    discovery_group.add_argument(
        "--current",
        action="store_true",
        help="Fetch latest values of every data item from /current",
    )

    discovery_group.add_argument(
        "--sample",
        action="store_true",
        help="Fetch observation history from /sample (bounded by --count)",
    )

    discovery_group.add_argument(
        "--assets",
        action="store_true",
        help="Fetch asset inventory from /assets (tools, fixtures, programs)",
    )

    discovery_group.add_argument(
        "-n",
        "--count",
        type=int,
        default=100,
        metavar="N",
        help="Maximum observations for --sample (default: 100, capped at 500)",
    )

    # Standard dangerous options (--confirm only; MTConnect has no write ops
    # and no fuzz surface, so no --fuzz flags are offered at all).
    add_dangerous_options(mtconnect_parser, include_fuzz=False)

    return mtconnect_parser
