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
| `cat FILE` | decrypt any lab file to stdout (the textconv driver uses it) |

Run them as `uv run --frozen python -m tools.lab <command>` from the oida
checkout root.

## Key handling

- One key, shared by the maintainers. Lose it and the config is gone: keep
  it in the password manager.
- Removing a maintainer: new key and re-encrypt every `.enc` file (no
  `rekey` command yet; add one when it is first needed), **and** rotate the
  device and Shelly passwords: they have seen the plaintext.
- The cipher is confined to `store.py`. If the team grows, swap it for sops +
  age (per-person keys) without touching the rest.
