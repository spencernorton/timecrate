<p align="center"><img src="gui/dev.norvi.Timecrate.png" width="96" alt="Timecrate recovery icon"></p>

<h1 align="center">Timecrate</h1>

<p align="center">
  <strong>The part of a machine you cannot reinstall, encrypted, signed and off-site — and proof that it restores.</strong><br>
  A disaster-recovery backup for Ubuntu that ships configuration, secrets and hand-tuned state to any rclone remote as one small signed archive, and checks on a schedule that the archive really brings a machine back.
</p>

<p align="center">
  <a href="https://norvitech.com/norvi-os/"><img alt="Part of NorviOS" src="https://img.shields.io/badge/NorviOS-component-FD8024.svg"></a>
  <a href="https://github.com/spencernorton/timecrate/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/spencernorton/timecrate/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/spencernorton/timecrate/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/spencernorton/timecrate?label=release"></a>
  <a href="#install"><img alt="Install the Ubuntu release package" src="https://img.shields.io/badge/install-.deb-2D2D2D.svg"></a>
  <a href="LICENSE"><img alt="Licence" src="https://img.shields.io/badge/licence-GPL--2.0--or--later-blue.svg"></a>
  <a href="https://buy.stripe.com/8x26oH2U44f65TRe574wM04"><img alt="Donate" src="https://img.shields.io/badge/donate-Stripe-635bff.svg?logo=stripe&logoColor=white"></a>
</p>

<p align="center"><picture><source media="(prefers-reduced-motion: reduce)" srcset="docs/demos/timecrate-window-still.png"><img src="docs/demos/timecrate-window.gif" alt="Review backup status and the kit list, then open retention and backup settings." width="900"></picture></p>

The real Timecrate window with synthetic CLI replies. Backup counts, history and remote state are demonstration fixtures; the clip exercises the interface. [Recording source and still image](docs/demos/README.md).

```mermaid
flowchart LR
    State[Selected files and package manifest] --> Pack[Archive and compress]
    Pack --> Sign[Encrypt and sign]
    Sign --> Remote[(Your rclone remote)]
    Remote --> Verify[Verify signature and decrypt]
    Escrow[Your off-machine recovery keys] --> Verify
    Verify --> Restore[Restore or recovery drill]
```

Timecrate backs up the state a package manager cannot recreate. Recovery
authenticates a kit before extracting it; the optional desktop window calls the same CLI.

Timecrate does not image a disk. It backs up the slice of a machine that a package manager cannot
give back — `/etc`, your keys and dotfiles, settings, documents, the software under `/usr/local` —
usually a few hundred megabytes, together with a manifest of everything that *can* be reinstalled.
A rebuilt machine gets its packages from the manifest and the rest from the kit.

## What it does

**One small kit a night.** `tar` over the paths you list, `zstd` with a long window on every core,
then Full Post-Quantum Encryption (`TIMECRATE-PQ3`, `.tar.zst.pq`): encrypted with `ML-KEM-1024`
and streaming AES-256-GCM AEAD, and signed by a standalone `SLH-DSA-SHA2-256f` key. The kit goes to
any rclone remote — Dropbox, Google Drive, B2, S3, SFTP — or to a folder on an attached drive or a
mounted share, and, if you want 3-2-1, is mirrored to a second place.

**Restores check before they write.** Every path that extracts a kit verifies its signature before
a single byte lands on disk, so someone with write access to your remote cannot plant an archive
that a restore would unpack as root. Restoring a kit older than the newest one recorded needs
`--force`, because an old kit carries a perfectly valid signature.

**Recovery needs nothing installed from this package.** A Full-PQE kit opens with standard OpenSSL
3.5+ (via the self-contained `pq-envelope.py`), `zstd` and `tar` — zero GnuPG required — and legacy
pre-3.5 `.tar.zst.gpg` kits open with `gpg`, `zstd` and `tar`. The exact commands are on a printable
sheet together with your escrowed keys ([BREAK-GLASS.md](docs/BREAK-GLASS.md)). Since 3.1.0 the
sheet also downloads as a PDF, and Google Drive is a direct sign-in destination
(`remote connect --provider drive`, with the folder picked in the window).

**Full Post-Quantum Encryption (`TIMECRATE-PQ3`, default since 3.5.0).** With the default
`TIMECRATE_CRYPTO=pq`, each new kit (`.tar.zst.pq`) streams `tar | zstd` directly into an
authenticated post-quantum envelope with zero GPG and zero RSA: `ML-KEM-1024` (FIPS 203) +
algorithm/length-framed HKDF-SHA512 + chunked AES-256-GCM AEAD (binding the full header digest as
AAD) + a mandatory hash-based `SLH-DSA-SHA2-256f` (FIPS 205) signature verified before decapsulation
— using only standard system OpenSSL 3.5+ and `libcrypto`. With optional `mceliece` /
`python3-mceliece` packages installed, `TIMECRATE_CRYPTO=pq-mceliece` combines lattice
(`ML-KEM-1024`) and code-based (`Classic-McEliece-6960119`) KEMs in one envelope for
algorithm-family diversity. Compact 172-byte seed-only ML-KEM keys fit in a single scannable QR code
on the recovery sheet, and all earlier `TIMECRATE-PQ2`, `TIMECRATE-PQ1`, and `classic` `.tar.zst.gpg`
kits remain 100% readable in every posture.

**It proves itself on a schedule.** A monthly drill imports only the escrowed key into an empty
keyring and decrypts a real kit from the remote, then authenticates every other kit there. A
quarterly capstone rebuilds a machine from a kit inside a real virtual machine — packages, desktop
settings, a reboot — where [multipass](https://canonical.com/multipass) is installed.

**It refuses to fail quietly.** A kit too big or too small for its size rails is not shipped; a kit
missing a manifest the restore needs raises an alert; a remote that lost kits, or went back in time,
raises one the same night. `timecrate coverage` shows what no kit contains. Alerts go to the system
journal, and to any command you name.

**Retention keeps history.** The newest 14 kits, plus the first kit of each of the last 12 months
and of each of the last 3 years, per remote.

## Install

The signed NorviTech APT archive carries Timecrate in its candidate channel. Use the GitHub release package below for a manual install.

### Ubuntu 26.04 — the release packages

Download `timecrate_*_all.deb`, `timecrate-gui_*_all.deb` and `SHA256SUMS.txt` from the
[latest release](https://github.com/spencernorton/timecrate/releases/latest), then:

```bash
sha256sum --check --ignore-missing SHA256SUMS.txt &&
  sudo apt install ./timecrate_*_all.deb ./timecrate-gui_*_all.deb
```

`timecrate-gui` is the optional desktop window; a server needs only `timecrate`. Installing
enables the daily backup, the monthly drill and the quarterly capstone timers, and an upgrade
keeps them as they are.

Upgrading a machine that runs the packages from before 3.0.0? Follow
[MIGRATING.md](docs/MIGRATING.md): the kits already on your remote are read as they are.

## Set it up

1. **Say whose machine it is.** `sudo timecrate config set-user <login>` names the account whose
   home is backed up and whose keys are used; until it is set, the nightly backup has nobody to
   act for. Then look over `/etc/timecrate/include` — the default is a starting point, not a
   survey of your machine. `sudo timecrate backup --dry-run` shows what a kit would hold, and
   `timecrate coverage` what nothing covers.
2. **Choose where the kits go**, as that user. One of:
   - a cloud account: `timecrate remote connect` (Dropbox by default, `--provider drive` for
     Google Drive, any other rclone backend by name), then
     `timecrate remote set-path <remote:path>`;
   - a remote rclone already knows: `timecrate remote list`, then `set-path <name>:<path>`;
   - a folder: `timecrate remote set-path /media/you/drive/TIMECRATE` — an attached drive, a
     mounted share, or a folder another program syncs. It has to exist and be writable by that
     user, and a drive that is not mounted stops the backup rather than being quietly replaced
     by a directory on the disk you are backing up.

   Give each machine a folder of its own. A kit is named by its date and nothing else, so two
   machines sending to one folder would count, prune and try to verify each other's kits.

   For a second copy somewhere else: `timecrate remote set-mirror <remote:path>|<folder>`.
3. **Make the keys**, as that user: `timecrate init` (or `timecrate init --mceliece` for Dual-KEM).
   Then escrow the secret key(s) **off this machine** — `timecrate escrow-doc` writes a printable
   sheet with scannable QR codes (including a compact 172-byte ML-KEM seed PEM), and
   `timecrate pq export --out pq-secret.pem` writes a key file. Secret keys are deliberately never
   in the backups: without an escrowed copy, the kits are unrecoverable.
4. **Prove it**: `sudo timecrate backup`, then `sudo timecrate recovery-drill`, then
   `sudo timecrate escrow-confirm`.
5. **Hear about failures**: set `TIMECRATE_ALERT_CMD` (below) and run `sudo timecrate alerts test`.

The window (`timecrate-gui`) does all of this too, and every button runs the same command-line
tool, so a machine without a desktop loses nothing.

## Alerts

A failed backup, drill or capstone is always written to the journal. To be told anywhere else, put
an executable in `TIMECRATE_ALERT_CMD` (in `/etc/timecrate/timecrate.conf`, or in the root-only
`/etc/timecrate.env` if it needs a token). Every alert runs it as

```
<command> <severity> <title> <key>        # the message on standard input
```

with severity `critical`, `warn` or `info`, and a key naming the kind of alert (`backup`, `remote`,
`drill`, `capstone`, `overnight`, `unit-<name>`, `test`) so a receiver can update one message
instead of adding another. Exit 0 means delivered. For example, to mail yourself:

```sh
#!/bin/sh
mail -s "[$1] $2" you@example.com
```

`TIMECRATE_PQ_ESCROW_KEY_CMD` (plus optional `TIMECRATE_MCELIECE_ESCROW_KEY_CMD` for Dual-KEM, and
`TIMECRATE_ESCROW_KEY_CMD` for legacy GPG) works the same way for escrowed keys: a command that
prints the key from your password manager or secret store lets the drill prove the off-box copy,
and lets `timecrate harden` check it before removing the on-box one.

## Documentation

- [docs/RESTORE.md](docs/RESTORE.md): rebuilding a machine from a kit, in order
- [docs/BREAK-GLASS.md](docs/BREAK-GLASS.md): recovery without Timecrate installed (Full PQE + legacy GPG)
- [docs/MIGRATING.md](docs/MIGRATING.md): moving from the packages before 3.0.0
- `man timecrate`, `man timecrate-gui`: every command, setting and file
- [CHANGELOG.md](CHANGELOG.md): one entry per release
- [NOTICE](NOTICE): provenance and licence

## Where your data lives

| Path | Purpose |
|---|---|
| `/etc/timecrate/timecrate.conf` | Settings (world-readable: never credentials) |
| `~/.config/timecrate/timecrate.conf` | The account's own settings: destination, second copy, retention, kit posture. Read as settings, never run |
| `/etc/timecrate/include`, `/etc/timecrate/exclude` | What goes into a kit, and what is pruned from it |
| `/etc/timecrate.env` | Root-only secrets, mode 0600, for your alert or escrow-key command. Only its `RCLONE_*` settings reach rclone |
| `~/.config/timecrate/` | The keyring, the escrow file and the pinned signing fingerprint — never in a kit |
| `~/.config/rclone/rclone.conf` | rclone's own configuration and token — never in a kit |
| `~/.local/state/timecrate/` | History, status and the anti-rollback anchor |
| `/var/lib/timecrate/staging` | Root-only working space while a kit is built or restored |

Timecrate talks to nothing but your remote, and to whatever your alert and escrow-key commands
reach.

## Contributing and support

- Bugs and feature requests: [open an issue](https://github.com/spencernorton/timecrate/issues/new/choose). Questions: [Discussions](https://github.com/spencernorton/timecrate/discussions).
- Security reports: [private vulnerability reporting](https://github.com/spencernorton/timecrate/security/advisories/new). See [SECURITY.md](SECURITY.md). There is no e-mail address; that is deliberate.
- Pull requests are welcome; read [CONTRIBUTING.md](CONTRIBUTING.md) first. Changes are reviewed and merged on GitHub, then shipped in tagged releases.
- If this saves you time, you can [support its development](https://buy.stripe.com/8x26oH2U44f65TRe574wM04).

## Development

The suites install packages and replace rclone with fakes, so they run as root in a throwaway
container:

```bash
docker run --rm -v "$PWD":/repo:ro ubuntu:26.04 bash /repo/tests/checks.sh
docker run --rm -v "$PWD":/repo:ro ubuntu:26.04 bash /repo/tests/gui-smoke.sh
tests/package.sh                     # installs and upgrades the packages under systemd
scripts/build.sh                     # both .deb packages, into dist/
```

## Licence

[GPL-2.0-or-later](LICENSE) © Spencer Norton

Timecrate was developed alongside a fork of [Timeshift](https://github.com/linuxmint/timeshift)
and shares no code with it; it is not affiliated with Linux Mint.
