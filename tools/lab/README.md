# tools/lab: physical lab tooling (maintainers only)

Not part of the shipped package (`tools/` is outside `src/` and not in
`MANIFEST.in`). The lab data lives in the private repo
`git@github.com:f0rw4rd/oida-lab.git`, encrypted with one shared Fernet key.

## Layout

```
oida/                      this repo
  tools/lab/               the tool
  lab/                     gitignored: clone of oida-lab
    lab.yaml.enc           the config (format: tools/lab/lab.example.yaml)
    projects/*.enc         PLC project files
~/.config/oida/lab.key     the key (0600), outside both repos
```

The tool finds `lab/` in the main checkout even when run from a worktree
under `.claude/worktrees/`. Overrides: `OIDA_LAB_DIR`, `OIDA_LAB_KEY_FILE`,
`OIDA_LAB_KEY` (the key itself, e.g. for a one-off shell).

## Setup on a new machine

```sh
git clone git@github.com:f0rw4rd/oida-lab.git lab   # from the oida checkout root
# put the key at ~/.config/oida/lab.key, chmod 600 (from the password manager)
python -m tools.lab paths                            # all three present?
python -m tools.lab validate
```

Plaintext diffs in the lab clone (per clone, local git config):

```sh
cd lab
echo '*.enc diff=oida-lab' > .gitattributes           # once, committed in oida-lab
git config diff.oida-lab.textconv "$(realpath ../tools/lab/textconv)"
```

## First-time bootstrap (new lab, no key yet)

```sh
python -m tools.lab keygen      # writes ~/.config/oida/lab.key; back it up NOW
python -m tools.lab edit        # starts from lab.example.yaml
cd lab && git add lab.yaml.enc .gitattributes && git commit -m "add lab config"
```

## Commands

| command | does |
|---|---|
| `paths` | where the clone, config and key are, and whether they exist |
| `keygen` | new key; refuses to overwrite |
| `edit` | decrypt to `/dev/shm`, `$EDITOR`, validate, re-encrypt only if changed |
| `show [--reveal]` | print the config; credentials redacted by default |
| `validate` | decrypt and check the format |
| `health [dev...] [--wait] [--json]` | ping + TCP connect per device; exit 2 if any is down |
| `power status [name...]` | outlet on/off, watts, and which devices it feeds |
| `power on NAME` | switch an outlet (or a device's outlet) on |
| `power off\|cycle NAME --confirm` | refuses without `--confirm`; cycle waits for every device on the outlet, refuses inside the cooldown unless `--force` |
| `net leases` | DHCP leases networkd handed out on the lab NIC (dynamic and static) |
| `net pin-leases [--dry-run]` | pin every new dynamic lease as a static one (sudo), save an encrypted copy in oida-lab |
| `cat FILE` | decrypt any lab file to stdout (the textconv driver uses it) |

Run them as `uv run --frozen python -m tools.lab <command>` from the oida
checkout root.

## Lab NIC (systemd-networkd)

The lab NIC is configured by `/etc/systemd/network/10-knx.network` on the
host (encrypted copy: `lab/host/10-knx.network.enc`): one host address per
device subnet, plus networkd's DHCP server for devices that want DHCP.

```sh
python -m tools.lab cat lab/host/10-knx.network.enc | sudo tee /etc/systemd/network/10-knx.network
sudo networkctl reload
```

A device that takes a DHCP address from us keeps it for good once pinned:
`python -m tools.lab net pin-leases` turns every new dynamic lease into a
`[DHCPServerStaticLease]` in `10-knx.network.d/50-static-leases.conf` (an
existing pin is never moved) and stores an encrypted copy under `lab/host/`.
The NIC comes from `network.interface` in the lab config.

## Python API (for tests)

```python
from tools.lab import Lab, LabError

lab = Lab.load()  # decrypt + validate once; LabError if missing
m241 = lab.device("m241")
host, port = m241.target("codesys")  # port from config, else the protocol default
m241.option("modbus", "unit_id", 1)  # protocol-specific settings
m241.credentials, m241.allow_write
m241.health()  # Health(ok, results) from ping + tcp
m241.wait_healthy()  # poll until up or boot_timeout
m241.require_healthy()  # raise LabError with the summary if down
```

Health checks come from the device's `health:` list (default `[ping, tcp]`);
`tcp` connects to every TCP port of the device's `protocols:`. UDP-only
devices (BACnet, KNX) need `probe`, which is not implemented yet. A failed
check that is routed into a local docker bridge says so: the mock network
`oida-test_ics-network` (172.19.0.0/16) shadows the lab subnet while it exists.

## Lab tests (tests/lab)

```python
@pytest.mark.lab_device("m241")              # health-checked before the test
def test_codesys_banner(lab_device):
    host, port = lab_device.target("codesys")

@pytest.mark.lab_device("m241", write=True)  # skipped unless allow_write: true
def test_write_coil(lab_device): ...

def test_across_devices(lab):                # the session-wide Lab
    lab.device("s7-1200").require_healthy()
```

`./scripts/run-all-tests.sh lab` runs them serially and strict (missing key,
config or device fails). `OIDA_LAB_RECOVER=1` lets a test power-cycle a
device it finds down; every device on that outlet goes down too. A device
still down fails the test with the health summary.

## Key handling

- One key, shared by the maintainers. Lose it and the config is gone: keep
  it in the password manager.
- Removing a maintainer: new key and re-encrypt every `.enc` file (no
  `rekey` command yet; add one when it is first needed), **and** rotate the
  device and Shelly passwords: they have seen the plaintext.
- The cipher is confined to `store.py`. If the team grows, swap it for sops +
  age (per-person keys) without touching the rest.
