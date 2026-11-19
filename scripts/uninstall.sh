#!/bin/bash
# Celador uninstall.
#
#   sudo ~/code/celador/scripts/uninstall.sh [--purge]
#   scripts/uninstall.sh --dry-run --prefix DIR [--purge]   # against a dry-run install tree, no root
#
# 1. Quits Celador first, so anything it suspended is resumed (SPEC
#    "Suspended processes"). If the daemon's job isn't loaded it is loaded
#    for that, and the connection starts it (socket activation); a daemon
#    that is off is started and then quit.
# 2. Unloads the daemon and stops Celador.app in every configured account's
#    session.
# 3. Removes the binaries, Celador.app, the launchd plists, the shipped
#    catalog, and /usr/local/bin/tidy if it is still the copy install.sh put
#    there (its hash is recorded at install; a tidy someone replaced stays).
# 4. Keeps /Library/Application Support/Celador (config.json, the record,
#    events, verdicts, the profile) unless --purge. It removes the off flag,
#    so a later install starts Celador.
set -euo pipefail
LABEL="ai.elier.celador"
TRAY_LABEL="ai.elier.celador-tray"
PURGE=0
DRY=0
PREFIX=""
while [ $# -gt 0 ]; do
  case "$1" in
    --purge) PURGE=1 ;;
    --dry-run) DRY=1 ;;
    --prefix) PREFIX="$2"; shift ;;
    -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
    *) echo "uninstall.sh: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
say() { echo "celador uninstall: $*"; }

if [ "$DRY" = 1 ]; then
  [ -n "$PREFIX" ] || { echo "uninstall.sh: --dry-run needs --prefix DIR (a dry-run install tree)" >&2; exit 2; }
else
  [ "$(id -u)" = 0 ] || { echo "run it with sudo: sudo $0" >&2; exit 1; }
  [ -z "$PREFIX" ] || { echo "uninstall.sh: --prefix is for --dry-run" >&2; exit 2; }
fi

LIBEXEC="$PREFIX/usr/local/libexec"
BIN="$PREFIX/usr/local/bin"
PLIST="$PREFIX/Library/LaunchDaemons/$LABEL.plist"
TRAY_PLIST="$PREFIX/Library/LaunchAgents/$TRAY_LABEL.plist"
APP="$PREFIX/Applications/Celador.app"
SHARE="$PREFIX/usr/local/share/celador"
DATA="$PREFIX/Library/Application Support/Celador"
SOCK="$PREFIX/var/run/celador.sock"
# The configured accounts: allowed_uids in config.json, else the defaults.
UIDS="501 502"
if [ -f "$DATA/config.json" ]; then
  u="$(plutil -extract allowed_uids json -o - "$DATA/config.json" 2>/dev/null | tr -d '[] ' | tr ',' ' ' || true)"
  [ -n "$u" ] && UIDS="$u"
fi
# Quit as the admin who ran it; from a root shell, as the first configured
# account that exists.
AS_USER="${SUDO_USER:-$(id -un)}"
if [ "$AS_USER" = root ]; then
  for uid in $UIDS; do n="$(id -un "$uid" 2>/dev/null || true)"; [ -n "$n" ] && { AS_USER="$n"; break; }; done
fi

# 1. Quit (resumes what Celador suspended).
if [ -x "$BIN/celador" ]; then
  if [ "$DRY" = 1 ]; then
    echo "  would run: launchctl bootstrap system $PLIST (only if the job isn't loaded)"
    echo "  would run: sudo -u $AS_USER $BIN/celador start"
    echo "  would run: sudo -u $AS_USER $BIN/celador quit"
  else
    if [ -f "$PLIST" ] && ! launchctl print "system/$LABEL" >/dev/null 2>&1; then
      launchctl bootstrap system "$PLIST" 2>/dev/null && say "loaded the daemon's job so Celador can quit cleanly" || true
      for i in $(seq 1 30); do [ -S "$SOCK" ] && break; sleep 0.1; done
    fi
    sudo -u "$AS_USER" "$BIN/celador" start >/dev/null 2>&1 || true
    if sudo -u "$AS_USER" "$BIN/celador" quit >/dev/null 2>&1; then
      say "Celador quit (anything it suspended was resumed)"
    else
      say "WARNING: could not reach the daemon to quit it"
      if [ -s "$DATA/suspended.json" ] && grep -q '"pid"' "$DATA/suspended.json"; then
        say "WARNING: $DATA/suspended.json still lists processes Celador suspended; check each one and resume it with kill -CONT <pid>:"
        grep -o '"pid":[0-9]*' "$DATA/suspended.json" | cut -d: -f2 | sed 's/^/    pid /'
      fi
    fi
  fi
fi

# 2. Unload the daemon and stop the app in every configured account.
if [ "$DRY" = 1 ]; then
  echo "  would run: launchctl bootout system/$LABEL"
else
  launchctl bootout "system/$LABEL" 2>/dev/null && say "daemon unloaded" || say "daemon was not loaded"
fi
for uid in $UIDS; do
  if [ "$DRY" = 1 ]; then
    echo "  would run: launchctl bootout gui/$uid/$TRAY_LABEL"
  else
    launchctl bootout "gui/$uid/$TRAY_LABEL" 2>/dev/null && say "Celador.app stopped for user $uid" || true
  fi
done

# 3. Remove what install.sh installed.
if [ -e "$BIN/tidy" ]; then
  if [ -f "$SHARE/tidy.sha256" ] && [ "$(shasum -a 256 "$BIN/tidy" | awk '{print $1}')" = "$(awk '{print $1}' "$SHARE/tidy.sha256")" ]; then
    rm -f "$BIN/tidy"
    say "removed $BIN/tidy (the copy install.sh made)"
  else
    say "kept $BIN/tidy: it isn't the copy install.sh made"
  fi
fi
rm -f "$PLIST" "$TRAY_PLIST" "$LIBEXEC/celadord" "$BIN/celador" "$SOCK"
rm -rf "$APP" "$SHARE"
say "removed the binaries, Celador.app, the catalog and the launchd plists"
if [ "$PURGE" = 1 ]; then
  rm -rf "$DATA"
  say "removed $DATA"
else
  rm -f "$DATA/off"
  say "kept $DATA (config.json, the record, events, verdicts, the profile); --purge removes it"
fi
