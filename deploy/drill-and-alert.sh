#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Spencer Norton
#
# Monthly proof that the backups are still decryptable AND the escrow survives.
#
# Drill key: the OFF-box escrow copy when TIMECRATE_ESCROW_KEY_CMD is set -- the copy a wiped OS
# cannot destroy, and the only one left after `harden`. Otherwise the on-box escrow file.
#
# Alert severity is split: drill failure, a stale kit or escrow divergence are critical; "escrow
# host unreachable" and "the off-box key could not be fetched" are warnings -- a sleeping laptop
# is not an incident, but a drill that quietly stopped using the off-box copy should not be silent.
set -uo pipefail
HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
TC="$(command -v timecrate 2>/dev/null || echo "$HERE/../timecrate")"
[ -x "$TC" ] || { echo "timecrate not found on PATH" >&2; exit 1; }
HOST="$(hostname)"
# systemd hands us /etc/timecrate.env via EnvironmentFile=, but not the 0644 config file the
# tool itself reads -- and the escrow-verification target lives there.
# Sourced for this script's own use only. `set -a` would also EXPORT every TIMECRATE_* value, and
# the engine treats an exported TIMECRATE_* as the caller's override of BOTH config files -- so the
# system file's TIMECRATE_REMOTE silently beat the per-user one the window writes, and the drill
# fetched from a remote no backup had used for days (2026-11-01). Un-export what the files set; the
# engine reads the same files itself, in its own order. Pre-existing environment is untouched.
_tc_preset="$(compgen -e | grep '^TIMECRATE_' || true)"
for f in /etc/timecrate/timecrate.conf /etc/timecrate.env; do
  # shellcheck disable=SC1090
  [ -r "$f" ] && { set -a; . "$f"; set +a; }
done
for _v in $(compgen -v | grep '^TIMECRATE_' || true); do
  printf '%s\n' "$_tc_preset" | grep -qxF "$_v" || export -n "${_v?}"
done
TC_USER="${TIMECRATE_USER:-$(id -un)}"
USER_HOME="$(getent passwd "$TC_USER" | cut -d: -f6)"
CONF_DIR="${TIMECRATE_CONF:-$USER_HOME/.config/timecrate}"
SEC="$CONF_DIR/timecrate-secret.asc"
PQ_SEC="${TIMECRATE_PQ_SECRET:-$CONF_DIR/pq-secret.pem}"

# Drop privileges without sudo (so timecrate-drill.service can enforce NoNewPrivileges=true)
# and strip root-only /etc/timecrate.env secrets before running as $TC_USER.
_TC_ASUSER_DROP=()
if [ "$(id -u)" = 0 ] && [ "$TC_USER" != root ]; then
  while IFS= read -r _v; do
    case "$_v" in ''|PWD|OLDPWD|SHLVL|_|PATH) ;; *) _TC_ASUSER_DROP+=(-u "$_v");; esac
  done < <(env -i bash -c 'set -a; . "$1" >/dev/null 2>&1; compgen -e' _ /etc/timecrate.env 2>/dev/null || true)
fi
asuser(){
  if [ "$(id -u)" = 0 ] && [ "$TC_USER" != root ]; then
    setpriv --reuid "$(id -u "$TC_USER")" --regid "$(id -g "$TC_USER")" --init-groups --inh-caps=-all -- \
      env "${_TC_ASUSER_DROP[@]}" HOME="$USER_HOME" USER="$TC_USER" LOGNAME="$TC_USER" "$@"
  else
    "$@"
  fi
}
ssh_sq(){ printf "'%s'" "${1//\'/\'\\\'\'}"; }

TMPKEY="" TMPPQKEY="" LOGTMP=""
cleanup(){
  [ -n "$TMPKEY" ] && rm -f -- "$TMPKEY"
  [ -n "$TMPPQKEY" ] && rm -f -- "$TMPPQKEY"
  [ -n "$LOGTMP" ] && rm -f -- "$LOGTMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM   # EXIT trap does not fire on untrapped signals -- a ^C'd manual run must still purge the fetched key

critical=""; warning=""
KEYFILE=""; PQKEYFILE=""
if [ -n "${TIMECRATE_ESCROW_KEY_CMD:-}" ]; then
  TMPKEY="$(mktemp)"; chmod 600 "$TMPKEY"        # 0600: this is the disaster-recovery master key
  "$TIMECRATE_ESCROW_KEY_CMD" > "$TMPKEY" 2>/dev/null || true
  if grep -q 'BEGIN PGP PRIVATE KEY BLOCK' "$TMPKEY" 2>/dev/null; then
    KEYFILE="$TMPKEY"
    echo "[drill] using the OFF-box escrow key (TIMECRATE_ESCROW_KEY_CMD)"
  else
    echo "[drill] TIMECRATE_ESCROW_KEY_CMD returned no secret key — falling back to the on-box escrow file"
    warning="the off-box escrow key could not be fetched (TIMECRATE_ESCROW_KEY_CMD), so this drill used the on-box copy"
  fi
fi
if [ -n "${TIMECRATE_PQ_ESCROW_KEY_CMD:-}" ]; then
  TMPPQKEY="$(mktemp)"; chmod 600 "$TMPPQKEY"
  "$TIMECRATE_PQ_ESCROW_KEY_CMD" > "$TMPPQKEY" 2>/dev/null || true
  if grep -q 'BEGIN PRIVATE KEY' "$TMPPQKEY" 2>/dev/null; then
    PQKEYFILE="$TMPPQKEY"
    echo "[drill] using the OFF-box PQ escrow key (TIMECRATE_PQ_ESCROW_KEY_CMD)"
  else
    echo "[drill] TIMECRATE_PQ_ESCROW_KEY_CMD returned no PQ secret key — falling back to on-box PQ secret"
    warning="${warning:+$warning; }the off-box PQ escrow key could not be fetched (TIMECRATE_PQ_ESCROW_KEY_CMD)"
  fi
fi

LOGTMP="$(mktemp)"
DRILL_ARGS=()
[ -n "$PQKEYFILE" ] && DRILL_ARGS+=(--pq-key "$PQKEYFILE")
[ -n "$KEYFILE" ] && DRILL_ARGS+=("$KEYFILE")
"$TC" recovery-drill "${DRILL_ARGS[@]}" 2>&1 | tee "$LOGTMP"
RC="${PIPESTATUS[0]}"

if ! { [ "$RC" -eq 0 ] && grep -q 'RECOVERY DRILL PASSED' "$LOGTMP"; }; then
  why="$(sed -n 's/.*RECOVERY DRILL FAILED — \(.*\)\. FIX ESCROW.*/\1/p' "$LOGTMP" | tail -1 | cut -c1-500)"
  critical="the drill FAILED — ${why:-the latest cloud kit did not decrypt and verify}"
fi
grep -q 'DRILL STALE' "$LOGTMP" \
  && critical="${critical:+$critical; }the newest cloud kit is STALE (daily backups may have stopped)"

# Off-box escrow survival: a wipe destroys the on-box key; verify a wipe-surviving copy still
# matches. Skipped on a hardened box (no on-box file left to compare against — the drill above
# already proved the off-box copy instead).
if asuser test -f "$SEC" && [ -n "${TIMECRATE_ESCROW_SSH:-}" ]; then
  ESC_PATH="${TIMECRATE_ESCROW_SSH_PATH:-.timecrate/timecrate-secret.asc}"
  ESC_Q="$(ssh_sq "$ESC_PATH")"
  src="$(asuser sha256sum "$SEC" 2>/dev/null | cut -d' ' -f1 || true)"
  idargs=(); [ -n "${TIMECRATE_ESCROW_SSH_KEY:-}" ] && idargs=(-i "$TIMECRATE_ESCROW_SSH_KEY")
  off="$(timeout 15 asuser ssh "${idargs[@]}" -o BatchMode=yes -o ConnectTimeout=8 \
          "$TIMECRATE_ESCROW_SSH" \
          "if [ -f $ESC_Q ]; then sha256sum $ESC_Q | cut -d' ' -f1; else echo MISSING; fi" \
          2>/dev/null || true)"
  if [ -z "$src" ]; then
    warning="${warning:+$warning; }could not hash local escrow file $SEC to compare with $TIMECRATE_ESCROW_SSH"
  elif [ -z "$off" ]; then
    warning="${warning:+$warning; }$TIMECRATE_ESCROW_SSH unreachable — could not verify the off-box escrow copy this run"
  elif [ "$off" = "MISSING" ] || [ "$off" != "$src" ]; then
    critical="${critical:+$critical; }the off-box escrow copy on $TIMECRATE_ESCROW_SSH is missing or no longer matches — wiped-OS recovery is at risk"
  fi
  if asuser test -f "$PQ_SEC" && [ -n "${TIMECRATE_ESCROW_SSH_PQ_PATH:-}" ]; then
    PQ_Q="$(ssh_sq "$TIMECRATE_ESCROW_SSH_PQ_PATH")"
    psrc="$(asuser sha256sum "$PQ_SEC" 2>/dev/null | cut -d' ' -f1 || true)"
    poff="$(timeout 15 asuser ssh "${idargs[@]}" -o BatchMode=yes -o ConnectTimeout=8 \
            "$TIMECRATE_ESCROW_SSH" \
            "if [ -f $PQ_Q ]; then sha256sum $PQ_Q | cut -d' ' -f1; else echo MISSING; fi" \
            2>/dev/null || true)"
    if [ -n "$psrc" ] && [ -n "$poff" ] && { [ "$poff" = "MISSING" ] || [ "$poff" != "$psrc" ]; }; then
      critical="${critical:+$critical; }the off-box PQ escrow copy on $TIMECRATE_ESCROW_SSH is missing or no longer matches"
    fi
  fi
fi

[ -z "$critical" ] && [ -z "$warning" ] && exit 0
if [ -n "$critical" ]; then SEV=critical; PROBLEM="$critical${warning:+; $warning}"; WHAT=PROBLEM
else SEV=warn; PROBLEM="$warning"; WHAT=warning; fi

printf 'Timecrate monthly check on %s: %s. Investigate the drill, the key escrow, the cloud kit or rclone.\n\n%s\n' \
  "$HOST" "$PROBLEM" "$(tail -12 "$LOGTMP")" \
  | "$HERE/alert.sh" "$SEV" "Timecrate recovery drill $WHAT on $HOST" drill
if [ "$SEV" = critical ]; then exit 1; else exit 0; fi
