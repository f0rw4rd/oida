"""python -m tools.lab <command>: maintainer CLI for the physical lab."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from tools.lab.config import load, parse, redact, validate
from tools.lab.errors import LabError
from tools.lab.lab import Lab
from tools.lab.net import leases_from_status, pin_leases, read_status
from tools.lab.paths import config_path, key_file, lab_dir
from tools.lab.store import generate_key, load_key, read_encrypted, write_encrypted

EXAMPLE = Path(__file__).with_name("lab.example.yaml")


def _scratch_dir() -> str | None:
    """tmpfs when available, so decrypted plaintext never reaches a disk."""
    shm = Path("/dev/shm")
    return str(shm) if shm.is_dir() and os.access(shm, os.W_OK) else None


def _ask_reedit() -> bool:
    try:
        answer = input("re-edit? [Y/n] ").strip().lower()
    except EOFError:
        return False
    return answer in ("", "y", "yes")


def cmd_paths(_args: argparse.Namespace) -> int:
    for label, path in (("lab dir", lab_dir()), ("config", config_path()), ("key", key_file())):
        print(f"{label:8} {path}  ({'present' if path.exists() else 'missing'})")
    return 0


def cmd_keygen(_args: argparse.Namespace) -> int:
    path = key_file()
    generate_key(path)
    print(f"wrote {path} (0600). Back it up in the password manager: losing it loses the config.")
    return 0


def cmd_edit(_args: argparse.Namespace) -> int:
    key = load_key()
    path = config_path()
    if not path.parent.is_dir():
        raise LabError(f"{path.parent} missing: clone oida-lab there first")
    before = read_encrypted(path, key) if path.exists() else EXAMPLE.read_bytes()
    editor = shlex.split(os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi")
    fd, tmp = tempfile.mkstemp(prefix="oida-lab-", suffix=".yaml", dir=_scratch_dir())
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(before)
        while True:
            subprocess.run([*editor, tmp], check=False)
            after = Path(tmp).read_bytes()
            try:
                errors = validate(parse(after))
            except LabError as e:
                errors = [str(e)]
            if not errors:
                break
            print("invalid, nothing saved:\n  " + "\n  ".join(errors), file=sys.stderr)
            if not _ask_reedit():
                return 1
        if path.exists() and after == before:
            print("unchanged")
            return 0
        write_encrypted(path, after, key)
        print(f"saved {path}; commit it in {path.parent}")
        return 0
    finally:
        os.unlink(tmp)


def cmd_show(args: argparse.Namespace) -> int:
    cfg = load()
    if not args.reveal:
        cfg = redact(cfg)
    print(json.dumps(cfg, indent=2))
    return 0


def cmd_validate(_args: argparse.Namespace) -> int:
    cfg = load()
    print(f"ok: {len(cfg['devices'])} devices, {len(cfg.get('power') or {})} power entries")
    return 0


def cmd_cat(args: argparse.Namespace) -> int:
    """Raw plaintext to stdout. Used as the git textconv driver in oida-lab."""
    sys.stdout.buffer.write(read_encrypted(Path(args.file), load_key()))
    return 0


def cmd_health(args: argparse.Namespace) -> int:
    lab = Lab.load()
    devices = [lab.device(n) for n in args.devices] or lab.devices
    results = [d.wait_healthy() if args.wait else d.health() for d in devices]
    if args.json:
        print(
            json.dumps(
                [
                    {"device": h.device, "ok": h.ok, "checks": [vars(r) for r in h.results]}
                    for h in results
                ],
                indent=2,
            )
        )
    else:
        for h in results:
            print(h.summary())
    return 0 if all(h.ok for h in results) else 2


def cmd_power(args: argparse.Namespace) -> int:
    lab = Lab.load()
    if args.action == "status":
        outlets = [lab.outlet(n) for n in args.names] or lab.outlets
        for outlet in outlets:
            state = outlet.status()
            on = {True: "ON", False: "OFF", None: "?"}[state.on]
            watts = f" {state.watts:.1f}W" if state.watts is not None else ""
            feeds = (
                ", ".join(d.name + ("" if d.enabled else " (disabled)") for d in outlet.devices)
                or "-"
            )
            print(f"{outlet.name}: {on}{watts}  feeds: {feeds}")
        return 0
    if len(args.names) != 1:
        raise LabError(f"power {args.action} takes exactly one outlet or device")
    outlet = lab.outlet(args.names[0])
    if args.action == "on":
        outlet.on()
        print(f"{outlet.name}: on")
        return 0
    if args.action == "off":
        outlet.off(confirm=args.confirm)
        print(f"{outlet.name}: off")
        return 0
    results = outlet.cycle(confirm=args.confirm, force=args.force, wait=not args.no_wait)
    for h in results:
        print(h.summary())
    return 0 if all(h.ok for h in results) else 2


def _interface(args: argparse.Namespace) -> str:
    if args.interface:
        return args.interface
    interface = (Lab.load().config.get("network") or {}).get("interface")
    if not interface:
        raise LabError("no network.interface in the lab config; pass --interface")
    return interface


def cmd_net(args: argparse.Namespace) -> int:
    interface = _interface(args)
    if args.action == "leases":
        dynamic, static = leases_from_status(read_status(interface))
        for kind, leases in (("dynamic", dynamic), ("static", static)):
            for lease in leases:
                print(f"{kind:8} {lease.address:15} {lease.mac}  {lease.hostname}")
        if not dynamic and not static:
            print(f"no DHCP leases on {interface}")
        return 0
    dropin, new, content = pin_leases(interface, dry_run=args.dry_run)
    if not new:
        print(f"nothing to pin: no new dynamic leases on {interface}")
        return 0
    for lease in new:
        print(f"pinned {lease.address} -> {lease.mac} {lease.hostname}")
    if args.dry_run:
        print(f"--dry-run: would write {dropin}:\n{content}")
        return 0
    copy = lab_dir() / "host" / dropin.parent.name / (dropin.name + ".enc")
    copy.parent.mkdir(parents=True, exist_ok=True)
    write_encrypted(copy, content.encode(), load_key())
    print(f"wrote {dropin}, reloaded networkd; commit {copy} in {lab_dir()}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m tools.lab", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("paths", help="where the lab clone, config and key are").set_defaults(
        func=cmd_paths
    )
    sub.add_parser("keygen", help="create a new lab key (new lab only)").set_defaults(
        func=cmd_keygen
    )
    sub.add_parser("edit", help="decrypt, edit, validate, re-encrypt").set_defaults(func=cmd_edit)
    show = sub.add_parser("show", help="print the config, secrets redacted")
    show.add_argument("--reveal", action="store_true", help="include secrets")
    show.set_defaults(func=cmd_show)
    sub.add_parser("validate", help="decrypt and check the config").set_defaults(func=cmd_validate)
    health = sub.add_parser("health", help="ping/tcp check devices; exit 2 if any is down")
    health.add_argument("devices", nargs="*", help="device names (default: all)")
    health.add_argument("--wait", action="store_true", help="poll until up or boot_timeout")
    health.add_argument("--json", action="store_true")
    health.set_defaults(func=cmd_health)
    power = sub.add_parser("power", help="Shelly outlets: status, on, off, cycle")
    power.add_argument("action", choices=["status", "on", "off", "cycle"])
    power.add_argument("names", nargs="*", help="outlet or device name(s)")
    power.add_argument("--confirm", action="store_true", help="allow off/cycle")
    power.add_argument("--force", action="store_true", help="cycle inside the cooldown")
    power.add_argument("--no-wait", action="store_true", help="don't wait for devices")
    power.set_defaults(func=cmd_power)
    net = sub.add_parser("net", help="lab NIC: DHCP leases (systemd-networkd)")
    net.add_argument("action", choices=["leases", "pin-leases"])
    net.add_argument("--interface", help="default: network.interface from the lab config")
    net.add_argument("--dry-run", action="store_true", help="show the drop-in, write nothing")
    net.set_defaults(func=cmd_net)
    cat = sub.add_parser("cat", help="decrypt any lab file to stdout (git textconv)")
    cat.add_argument("file")
    cat.set_defaults(func=cmd_cat)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except LabError as e:
        print(f"lab: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
