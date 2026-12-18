# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub:
**[Report a vulnerability](https://github.com/spencernorton/timecrate/security/advisories/new)**.
Do not open a public issue, and do not include keys, tokens, kit contents, hostnames or personal
paths in the report — a description and a minimal reproduction are enough.

There is no e-mail address for security reports; the advisory form is the only channel, and it is
the one that is monitored. You will get an acknowledgement within a week. Fixes ship as a tagged
release; the advisory is published once the release is out, and credits you unless you ask
otherwise.

## Supported versions

Only the latest tagged release is supported.

## What Timecrate does, and trusts

- The backup, the restore and the scheduled checks run as root, for one configured account. That
  account is trusted with what is in its own backups and nothing more: it must not be able to
  run anything as root, or have root read or write a file for it. So root does not act on the
  strength of anything in the account's home (3.2.0):
  - rclone, and GnuPG on the account's keyring, run as the account. Their configuration can name
    a program to start, and it starts as the account.
  - `~/.config/timecrate/timecrate.conf` is read as a list of settings, by the account, and is
    never executed. It can set where the backups go and how they are kept; what root runs or
    reads on the strength of a setting (alert and escrow commands, the include and exclude
    lists, paths) is set in `/etc/timecrate/timecrate.conf` only.
  - Status, history and the anti-rollback anchor are read and written as the account. Kits
    cross between root's staging directory, which is root-owned, and the account's processes
    as streams, never as paths.
  - What `/etc/timecrate.env` sets is removed from the environment of those processes; `RCLONE_*`
    variables are passed only to `rclone`, never to GnuPG, git or other helpers.
  - Post-quantum key material from the account's home is read as the account (`user_cat`) into a
    root-owned `0700` temporary directory before `openssl` or `pq-envelope.py` touches it, so root
    never traverses user-owned paths. In Full PQE postures (`pq` / `pq-mceliece`, default since
    3.5.0), the backup stream (`tar | zstd | pq-envelope.py`) stays entirely inside root's process
    boundary — unencrypted archive bytes never cross into an unprivileged GnuPG subprocess.
  - Temporary secret files created during PQ unwrap/sign are `0600` and zero-overwritten before
    unlinking; OpenSSL algorithm detection is fail-closed and decapsulation fingerprints are always
    derived from the private key itself.
  - The backup and monthly drill systemd units run with `NoNewPrivileges=true` (dropping privileges
    via `setpriv`, never `sudo`).

  Known limits:
  - A kit holds what the include list names, read as root, and the keys a kit is encrypted to
    and signed with are the account's to hold and to choose. So the account can read whatever
    is in a kit: leave out of the include list what that account must not see.
  - For `restore --to-root`, root does not rely on user-owned key files alone: a root-owned
    signer pin (`/etc/timecrate/signer.pin`, written by `sudo timecrate config pin-signer`,
    `escrow-confirm`, or `harden`) pins both PQ (`SLH-DSA`) and legacy GPG signing fingerprints, and
    `--to-root` requires the matching pin (or explicit `TIMECRATE_EXPECT_PQ_SIGNER` /
    `TIMECRATE_EXPECT_SIGNER`) plus typed `RESTORE` confirmation (or `--yes`).
  - A terminal shared between root and the account is protected from input injection by the
    kernel default (`dev.tty.legacy_tiocsti=0`, Linux 6.2 and later), not by Timecrate.
- In the default Full PQE postures (`pq` and `pq-mceliece`, `TIMECRATE-PQ3`), every kit (`.tar.zst.pq`)
  is encrypted directly into a streaming chunked AES-256-GCM AEAD envelope keyed by an
  algorithm+length-framed HKDF-SHA512 combiner over `ML-KEM-1024` (and optionally
  `Classic-McEliece-6960119`) and signed with a mandatory hash-based `SLH-DSA-SHA2-256f` (FIPS 205)
  signature verified before decapsulation — zero GPG and zero RSA. Existing legacy `TIMECRATE-PQ2`,
  `TIMECRATE-PQ1`, and `classic` GPG `.tar.zst.gpg` kits remain fully verifiable and restorable.
  Every path that extracts a kit verifies its signature(s) against pinned fingerprints before writing
  anything. The remote is not trusted: a kit that is unsigned, tampered with, truncated, or signed by
  another key is refused.
- The decryption key(s), escrow files, keyring and rclone configs are excluded from every kit,
  derived from the live configuration so that an edit to the exclude list cannot re-admit them.
- The window runs as the user and asks for administrator approval (polkit, `auth_admin` every
  time) only for the operations that need root, through an allow-list of commands.
- Network: only the rclone remote(s) you configure, and whatever your `TIMECRATE_ALERT_CMD` and
  `TIMECRATE_*ESCROW_KEY_CMD` commands reach. Both run as root, with `/etc/timecrate.env` in their
  environment: treat them as part of your trusted base.
