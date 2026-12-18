# Break-glass: recover without Timecrate

If Timecrate, or the machine it ran on, is gone, standard tools are enough — `openssl` (3.5+, via
the self-contained `pq-envelope.py`), `zstd` and `tar` for Full-PQE `.tar.zst.pq` kits (zero GnuPG
required), or `gpg`, `zstd` and `tar` for legacy pre-3.5 `.tar.zst.gpg` kits — plus your escrowed
secret key(s). Nothing from this package has to be installed.

## 0. What you need

- **The kit**: `timecrate-<ts>.tar.zst.pq` (Full PQE, 3.5.0+) or `timecrate-<ts>.tar.zst.gpg`
  (legacy hybrid/classic), fetched from the remote with rclone or downloaded from the provider's web
  interface. Kits written before 3.0.0 are named `timemachine-<ts>.tar.zst.gpg`; everything below
  applies to them unchanged, except that the manifests directory inside is called
  `TIMEMACHINE-MANIFESTS`.
- **Its checksum**: `<kit>.sha256`, beside it on the remote.
- **The escrowed secret key(s)**:
  - Full PQE (`TIMECRATE-PQ3`): `pq-secret.pem` (full or 172-byte seed-only ML-KEM-1024 PEM from
    your recovery sheet QR code / escrow), plus `mceliece-secret.pem` if Dual-KEM (`pq-mceliece`)
    was enabled, and `pq-sign-public.pem` (the SLH-DSA-SHA2-256f signing public key on your recovery
    sheet).
  - Legacy hybrid/classic (`.tar.zst.gpg`): `timecrate-secret.asc` (or pre-3.0
    `timemachine-secret.asc`) and `timecrate-signing-public.asc`, plus `pq-secret.pem` (and
    `pq-sign-public.pem` / `mceliece-secret.pem`) for PQ2/PQ1 hybrid kits.

## 1. Check integrity (BEFORE unwrapping)

Verify the downloaded file against its `.sha256` sidecar first — the checksum covers the outer
archive file as stored on the remote (whether PQ3, PQ2, PQ1, or classic):

```sh
sha256sum -c timecrate-<ts>.tar.zst.pq.sha256     # or .tar.zst.gpg.sha256 — must print: OK
```

The checksum only catches damage in transit. The signature verification below is the proof.

## 1a. Full PQE kits (`TIMECRATE-PQ3`, `.tar.zst.pq`, 3.5.0+) — zero GPG

Inspect line 1 of the kit (`head -c 14 KIT`). If it starts with `TIMECRATE-PQ3`, verify its
mandatory `SLH-DSA-SHA2-256f` signature and decrypt directly to `kit.tar.zst` with `pq-envelope.py`
(shipped in `/usr/libexec/timecrate/pq-envelope.py` and in every release repository; requires only
`python3` and OpenSSL 3.5+ `libcrypto.so.3`, plus `mceliece` or `python3-mceliece` if the kit also
used Classic McEliece):

```sh
python3 /usr/libexec/timecrate/pq-envelope.py unwrap \
  --input timecrate-<ts>.tar.zst.pq \
  --output kit.tar.zst \
  --ml-kem-secret pq-secret.pem \
  --sig-public pq-sign-public.pem \
  --require-sig
  # add --mceliece-secret mceliece-secret.pem if Dual-KEM (pq-mceliece) was enabled
```

`pq-envelope.py` verifies the mandatory `SLH-DSA-SHA2-256f` signature BEFORE decapsulating and
verifies every chunk's AES-256-GCM tag (binding header digest as AAD) before finishing `kit.tar.zst`.
Skip steps 1b, 2, and the `gpg` line of step 3 — go straight to extracting `kit.tar.zst` in step 3!

## 1b. Legacy post-quantum hybrid kits (`TIMECRATE-PQ2` / `TIMECRATE-PQ1`, `.tar.zst.gpg`)

Inspect line 1 of the kit (`head -c 14 KIT`). Classic GPG kits skip this section entirely.

### `TIMECRATE-PQ2` (3.3.0–3.4.x, streaming AEAD + SLH-DSA + inner GPG)

```sh
python3 /usr/libexec/timecrate/pq-envelope.py unwrap \
  --input timecrate-<ts>.tar.zst.gpg \
  --output inner.gpg \
  --ml-kem-secret pq-secret.pem \
  --sig-public pq-sign-public.pem          # omit only if the kit is unsigned
  # add --mceliece-secret mceliece-secret.pem if hybrid-mceliece was enabled
```

`pq-envelope.py` verifies the outer `SLH-DSA-SHA2-256f` post-quantum signature and every chunk's
AES-256-GCM tag before writing `inner.gpg`. Continue at step 2 with `inner.gpg`.

### `TIMECRATE-PQ1` (3.1.0–3.2.x legacy hybrid format)

Unwrap with `openssl` 3.5+ and `gpg`:

```sh
head -n1 KIT | cut -d' ' -f4 | base64 -d > kem.ct
openssl pkeyutl -decap -inkey pq-secret.pem -in kem.ct -secret kem.ss
od -An -tx1 -v kem.ss | tr -d ' \n' > kem.pass
tail -n +2 KIT | gpg --batch --pinentry-mode loopback --passphrase-file kem.pass -d -o inner.gpg
```

`inner.gpg` is now the ordinary signed GPG kit: continue at step 2 with it.

## 2. Import the legacy GPG keys (legacy `.tar.zst.gpg` kits only)

```sh
gpg --import timecrate-secret.asc            # decryption
gpg --import timecrate-signing-public.asc    # authentication
```

## 3. Decrypt (legacy GPG only) and extract `kit.tar.zst`

For legacy `.tar.zst.gpg` kits, never pipe `gpg` straight into `tar`: gpg reports the signature only
at the end of the stream, after tar has already written everything. Decrypt to `kit.tar.zst` and
check `VALIDSIG` first (Full-PQE `TIMECRATE-PQ3` kits already produced a verified `kit.tar.zst` in
step 1a):

```sh
# Legacy .tar.zst.gpg only:
gpg --status-file st.txt -o kit.tar.zst -d inner.gpg   # or timecrate-<ts>.tar.zst.gpg for classic
grep VALIDSIG st.txt    # MUST print a line with the signing fingerprint from the escrow sheet.
                        # No VALIDSIG means a forged or tampered kit: STOP.

# Extract (all kit formats — Full PQE and legacy):
mkdir -p restore        # inspect first: extract into ./restore
zstd -dc --long=27 < kit.tar.zst \
  | sudo tar --numeric-owner --acls --xattrs -xpf - -C restore
```

Decrypt on disk-backed space with room for about twice the kit, such as your home directory or
`/var/tmp`, and extract where there is room for the uncompressed contents as well: on a modern
Ubuntu `/tmp` is a RAM-backed tmpfs that cannot hold a kit. A decrypt that runs out of space ends
without a `VALIDSIG` line, and that is not evidence of tampering: check the free space (`df -h .`)
and gpg's own error first, then decrypt again where there is room.

`--long=27` matches the 128 MiB window the kit was compressed with and needs only about 128 MB of
memory, so recovery works on a small rescue machine.

To restore straight onto a freshly installed system instead of `./restore`, use `-C /` and leave
the manifests out — they describe the machine, they are not part of it:

```sh
zstd -dc --long=27 < kit.tar.zst \
  | sudo tar --numeric-owner --acls --xattrs \
      --exclude=TIMECRATE-MANIFESTS --exclude=TIMEMACHINE-MANIFESTS -xpf - -C /
```

## 4. Rebuild the packages from the manifest

First put the captured APT sources and their keyrings in place; third-party repositories fail
without them:

```sh
sudo mkdir -p /etc/apt/keyrings /usr/share/keyrings
sudo cp -a restore/etc/apt/sources.list /etc/apt/ 2>/dev/null || true
sudo cp -a restore/etc/apt/sources.list.d/. /etc/apt/sources.list.d/
sudo cp -a restore/etc/apt/trusted.gpg.d/. /etc/apt/trusted.gpg.d/
sudo cp -a restore/etc/apt/keyrings/. /etc/apt/keyrings/ 2>/dev/null || true
sudo cp -a restore/usr/share/keyrings/. /usr/share/keyrings/
```

Then replay the selections. Foreign architectures come first, or one package with an unavailable
dependency of another architecture makes apt refuse the whole transaction; and `merge-avail` is
required on a fresh machine, or `--set-selections` silently records nothing:

```sh
M=restore/TIMECRATE-MANIFESTS                 # restore/TIMEMACHINE-MANIFESTS in an older kit
while read -r a; do [ -n "$a" ] && sudo dpkg --add-architecture "$a"; done < "$M/dpkg-foreign-architectures.txt"
sudo apt-get update
sudo sh -c 'apt-cache dumpavail | dpkg --merge-avail'
sudo dpkg --set-selections < "$M/dpkg-selections.txt"
sudo apt-get dselect-upgrade
```

A very old kit may have no `dpkg-foreign-architectures.txt`. The architectures are still there, as
the `:arch` suffixes in `dpkg-selections.txt`:
`awk '{print $1}' "$M/dpkg-selections.txt" | sed -n 's/.*:\([a-z0-9-]*\)$/\1/p' | sort -u`.

The rest — desktop settings, units, crontabs — is in the extracted tree. [RESTORE.md](RESTORE.md)
has the whole machine in order.

> A kit is a plain `tar` of real paths (`etc/…`, `home/…`, `var/lib/…`), compressed with zstd and
> encrypted with `TIMECRATE-PQ3` (ML-KEM-1024 + AES-256-GCM + SLH-DSA-SHA2-256f, or legacy GnuPG
> for pre-3.5 kits). Any machine with OpenSSL 3.5+, Python 3, zstd and tar can open Full-PQE kits.
