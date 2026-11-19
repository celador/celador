#!/bin/bash
# Celador install and update: the daemon (root LaunchDaemon), the CLI, and
# Celador.app (the menu bar app, a LaunchAgent in every account's session).
#
#   sudo ~/code/celador/scripts/install.sh            install or update
#   scripts/install.sh --dry-run [--prefix DIR] [--users "501:alice,502:bob"]
#                                                      every check, into a temp folder, no root needed
#   scripts/install.sh --verify-only --prefix DIR      check an installed tree's owners and modes
#
# It builds the release binaries as the invoking user (cargo, never as root),
# checks the configured accounts (--users uid:name,...; by default those
# config.json allows, or for a new install the admin who ran it), installs
# with the emergency response in `observe`, creates config.json only when it
# is missing (never overwrites it; a new one lists the configured accounts),
# loads the daemon, and checks that every configured account can talk to it
# and that another user can't. Running it again is an update.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LABEL="ai.elier.celador"
TRAY_LABEL="ai.elier.celador-tray"
DRY=0
VERIFY_ONLY=0
PREFIX=""
USERS=""
ADMIN_GID=80

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --verify-only) VERIFY_ONLY=1 ;;
    --prefix) PREFIX="$2"; shift ;;
    --users) USERS="$2"; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "install.sh: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done

LIBEXEC="$PREFIX/usr/local/libexec"
BIN="$PREFIX/usr/local/bin"
DAEMONS="$PREFIX/Library/LaunchDaemons"
DATA="$PREFIX/Library/Application Support/Celador"
SOCK="$PREFIX/var/run/celador.sock"
PLIST="$DAEMONS/$LABEL.plist"
SHARE="$PREFIX/usr/local/share/celador"
APPS="$PREFIX/Applications"
APP="$APPS/Celador.app"
AGENTS="$PREFIX/Library/LaunchAgents"
TRAY_PLIST="$AGENTS/$TRAY_LABEL.plist"

say() { echo "celador install: $*"; }
fail() { echo "celador install: STOP: $*" >&2; exit 1; }
run() { if [ "$DRY" = 1 ]; then echo "  would run: $*"; else "$@"; fi; }

mode_of() { stat -f '%Lp' "$1"; }
owner_of() { stat -f '%u:%g' "$1"; }

# 1. Every configured account exists, has the configured name, and is an admin.
check_users() {
  local pair uid name real
  IFS=',' read -ra pairs <<< "$USERS"
  [ "${#pairs[@]}" -gt 0 ] || fail "no accounts configured"
  for pair in "${pairs[@]}"; do
    uid="${pair%%:*}"; name="${pair#*:}"
    [[ "$uid" =~ ^-?[0-9]+$ ]] || fail "bad account entry '$pair' (want uid:name)"
    real="$(dscl . -search /Users UniqueID "$uid" 2>/dev/null | awk 'NR==1{print $1}')"
    [ -n "$real" ] || fail "no account with user id $uid on this Mac"
    [ "$real" = "$name" ] || fail "user id $uid is '$real', not '$name'"
    dseditgroup -o checkmember -m "$name" admin >/dev/null 2>&1 || fail "$name ($uid) is not in the admin group"
    say "account $name ($uid) exists and is an admin"
  done
}

# Owners and modes of the installed tree. Owners are checked only as root
# (a dry run as a normal user can't chown).
verify_tree() {
  local bad=0 want_owner="0:$ADMIN_GID"
  check() { # path mode owner
    local p="$1" m="$2" o="$3"
    [ -e "$p" ] || { echo "  missing: $p" >&2; bad=1; return; }
    local am; am="$(mode_of "$p")"
    [ "$am" = "$m" ] || { echo "  wrong mode on $p: $am, want $m" >&2; bad=1; }
    if [ "$(id -u)" = 0 ] && [ -n "$o" ]; then
      local ao; ao="$(owner_of "$p")"
      [ "$ao" = "$o" ] || { echo "  wrong owner on $p: $ao, want $o" >&2; bad=1; }
    fi
  }
  check "$DATA" 750 "$want_owner"
  [ -e "$DATA/config.json" ] && check "$DATA/config.json" 640 "$want_owner"
  check "$LIBEXEC/celadord" 755 "0:0"
  check "$BIN/celador" 755 "0:0"
  check "$PLIST" 644 "0:0"
  check "$SHARE" 755 "0:0"
  check "$SHARE/catalog.json" 644 "0:0"
  [ -e "$BIN/tidy" ] && check "$BIN/tidy" 755 "0:0"
  check "$APP" 755 "0:0"
  check "$APP/Contents/MacOS/Celador" 755 "0:0"
  check "$APP/Contents/Info.plist" 644 "0:0"
  check "$TRAY_PLIST" 644 "0:0"
  if [ -d "$APP" ]; then
    codesign --verify --strict "$APP" 2>/dev/null || { echo "  $APP: its signature doesn't verify" >&2; bad=1; }
    [ "$(plutil -extract LSUIElement raw "$APP/Contents/Info.plist" 2>/dev/null)" = true ] || { echo "  $APP: LSUIElement is not set (it would get a Dock icon)" >&2; bad=1; }
    local w; w="$(find "$APP" -perm -o+w 2>/dev/null | head -1)"
    [ -z "$w" ] || { echo "  $APP: $w is writable by anyone" >&2; bad=1; }
  fi
  if [ -e "$SOCK" ]; then
    [ -S "$SOCK" ] || { echo "  $SOCK is not a socket" >&2; bad=1; }
    check "$SOCK" 660 "$want_owner"
  fi
  [ "$bad" = 0 ] || fail "owners or modes are wrong (see above)"
  say "owners and modes are right"
}

if [ "$VERIFY_ONLY" = 1 ]; then
  [ -n "$PREFIX" ] || [ "$(id -u)" = 0 ] || fail "--verify-only of the real install needs sudo"
  verify_tree
  exit 0
fi

if [ "$DRY" = 0 ]; then
  [ "$(id -u)" = 0 ] || fail "run it with sudo: sudo $REPO/scripts/install.sh (or --dry-run)"
  [ -z "$PREFIX" ] || fail "--prefix is for --dry-run"
else
  if [ -z "$PREFIX" ]; then PREFIX="$(mktemp -d "${TMPDIR:-/tmp}/celador-install-dry.XXXXXX")"; LIBEXEC="$PREFIX/usr/local/libexec"; BIN="$PREFIX/usr/local/bin"; DAEMONS="$PREFIX/Library/LaunchDaemons"; DATA="$PREFIX/Library/Application Support/Celador"; SOCK="$PREFIX/var/run/celador.sock"; PLIST="$DAEMONS/$LABEL.plist"; SHARE="$PREFIX/usr/local/share/celador"; APPS="$PREFIX/Applications"; APP="$APPS/Celador.app"; AGENTS="$PREFIX/Library/LaunchAgents"; TRAY_PLIST="$AGENTS/$TRAY_LABEL.plist"; fi
  say "dry run into $PREFIX"
fi

# The accounts, unless --users: on an update, the ones config.json allows;
# else the admin who invoked it (sudo's caller, or the current user for a
# dry run).
if [ -z "$USERS" ] && [ -f "$DATA/config.json" ]; then
  # A config.json without allowed_uids uses the daemon's defaults (501 502);
  # uids with no account here are skipped.
  cfg_uids="$(plutil -extract allowed_uids json -o - "$DATA/config.json" 2>/dev/null | tr -d '[] ' | tr ',' ' ' || true)"
  for uid in ${cfg_uids:-501 502}; do
    name="$(id -un "$uid" 2>/dev/null || true)"
    [ -n "$name" ] || continue
    # The defaults name only admin accounts that exist; an explicit list is
    # checked as it is.
    [ -n "$cfg_uids" ] || dseditgroup -o checkmember -m "$name" admin >/dev/null 2>&1 || continue
    USERS="$USERS${USERS:+,}$uid:$name"
  done
fi
if [ -z "$USERS" ]; then
  ME="${SUDO_USER:-$(id -un)}"
  [ "$ME" != root ] || fail "run it with sudo from an admin account, or pass --users uid:name,..."
  USERS="$(id -u "$ME"):$ME"
fi

check_users

# 2. Build as the invoking user (never cargo as root).
BUILD_USER="${SUDO_USER:-$(id -un)}"
CARGO="$(eval echo "~$BUILD_USER")/.cargo/bin/cargo"
if [ -x "$CARGO" ]; then
  say "building the release binaries as $BUILD_USER"
  if [ "$(id -u)" = 0 ] && [ "$BUILD_USER" != root ]; then
    sudo -u "$BUILD_USER" -H "$CARGO" build --release -j 6 --manifest-path "$REPO/Cargo.toml" -p celadord -p celador -p celador-app >/dev/null
  else
    "$CARGO" build --release -j 6 --manifest-path "$REPO/Cargo.toml" -p celadord -p celador -p celador-app >/dev/null
  fi
fi
for b in celadord celador celador-app; do
  [ -x "$REPO/target/release/$b" ] || fail "$REPO/target/release/$b is missing; build it with cargo build --release"
done
# Celador.app is assembled (and signed: Developer ID if there is one, else
# ad-hoc) as the invoking user, never as root.
if [ "$(id -u)" = 0 ] && [ "$BUILD_USER" != root ]; then
  sudo -u "$BUILD_USER" -H "$REPO/scripts/build-app.sh" >/dev/null
else
  "$REPO/scripts/build-app.sh" >/dev/null
fi
[ -x "$REPO/target/Celador.app/Contents/MacOS/Celador" ] || fail "$REPO/target/Celador.app was not built (scripts/build-app.sh)"
say "binaries: celadord $("$REPO/target/release/celadord" version | awk '{print $2}'), $(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)"

# Accounts with a GUI session (logged in), from the configured list.
gui_uids() {
  local pair uid
  IFS=',' read -ra pairs <<< "$USERS"
  for pair in "${pairs[@]}"; do
    uid="${pair%%:*}"
    launchctl print "gui/$uid" >/dev/null 2>&1 && echo "$uid"
  done
  return 0
}

# 3. Stop the running app in each account and the running daemon (an
# update), keeping the daemon's state.
if [ "$DRY" = 0 ]; then
  for uid in $(gui_uids); do
    launchctl bootout "gui/$uid/$TRAY_LABEL" 2>/dev/null && say "updating: stopped Celador.app for user $uid" || true
  done
fi
if [ "$DRY" = 0 ] && launchctl print "system/$LABEL" >/dev/null 2>&1; then
  say "updating: unloading the running daemon"
  launchctl bootout "system/$LABEL" 2>/dev/null || true
fi

# 4. Folders, binaries, plist, owners and modes.
mkdir -p "$LIBEXEC" "$BIN" "$DAEMONS" "$DATA" "$(dirname "$SOCK")"
install -m 755 "$REPO/target/release/celadord" "$LIBEXEC/celadord.new" && mv -f "$LIBEXEC/celadord.new" "$LIBEXEC/celadord"
install -m 755 "$REPO/target/release/celador" "$BIN/celador.new" && mv -f "$BIN/celador.new" "$BIN/celador"
install -m 644 "$REPO/packaging/$LABEL.plist" "$PLIST"
chmod 750 "$DATA"
if [ "$(id -u)" = 0 ]; then
  chown root:wheel "$LIBEXEC/celadord" "$BIN/celador" "$PLIST"
  chown root:admin "$DATA"
fi
plutil -lint "$PLIST" >/dev/null || fail "$PLIST is not a valid plist"

# 4b. catalog.json: what Celador knows about the software here. It ships with
# Celador and is replaced on every update (the owner's and Claude's verdicts are in
# catalog.local.json, which the daemon writes; it is never touched here). The
# daemon reloads it within 10 s and keeps the last good one if it's invalid.
"$LIBEXEC/celadord" check-catalog "$REPO/catalog/catalog.json" || fail "catalog/catalog.json is not valid (see above)"
mkdir -p "$SHARE"
chmod 755 "$SHARE"
install -m 644 "$REPO/catalog/catalog.json" "$SHARE/catalog.json.new" && mv -f "$SHARE/catalog.json.new" "$SHARE/catalog.json"
[ "$(id -u)" = 0 ] && chown root:wheel "$SHARE" "$SHARE/catalog.json"

# 4b2. Celador.app in /Applications and its LaunchAgent in
# /Library/LaunchAgents (root-owned, so neither account can change what the
# other's session runs). It starts at login in every account, with --login.
mkdir -p "$APPS" "$AGENTS"
rm -rf "$APP.new"
ditto "$REPO/target/Celador.app" "$APP.new"
chmod -R go-w "$APP.new"
[ "$(id -u)" = 0 ] && chown -R root:wheel "$APP.new"
rm -rf "$APP"
mv "$APP.new" "$APP"
chmod 755 "$APP"
install -m 644 "$REPO/packaging/$TRAY_LABEL.plist" "$TRAY_PLIST"
[ "$(id -u)" = 0 ] && chown root:wheel "$TRAY_PLIST"
plutil -lint "$TRAY_PLIST" >/dev/null || fail "$TRAY_PLIST is not a valid plist"
codesign --verify --strict "$APP" || fail "$APP: its signature doesn't verify"
say "Celador.app: installed $APP and $TRAY_PLIST"

# 4c. tidy: copied to /usr/local/bin/tidy so both accounts have it. Each
# account's Celador runs it as that account for approved leftovers (Celador
# never runs it as root). The source is TIDY_BIN, else the invoking user's
# ~/.local/bin/tidy; it must have the `paths` command Celador relies on.
BUILD_HOME="$(eval echo "~$BUILD_USER")"
TIDY_SRC="${TIDY_BIN:-$BUILD_HOME/.local/bin/tidy}"
if [ -x "$TIDY_SRC" ] && [ -f "$TIDY_SRC" ]; then
  # `tidy paths list --json` is read only; it fails on a tidy without `paths`.
  if [ "$(id -u)" = 0 ]; then tidy_ok() { sudo -u "$BUILD_USER" "$TIDY_SRC" paths list --json >/dev/null 2>&1; }; else tidy_ok() { "$TIDY_SRC" paths list --json >/dev/null 2>&1; }; fi
  if tidy_ok; then
    install -m 755 "$TIDY_SRC" "$BIN/tidy.new" && mv -f "$BIN/tidy.new" "$BIN/tidy"
    [ "$(id -u)" = 0 ] && chown root:wheel "$BIN/tidy"
    # The hash lets uninstall.sh remove only the copy made here.
    shasum -a 256 "$BIN/tidy" | awk '{print $1}' > "$SHARE/tidy.sha256"
    chmod 644 "$SHARE/tidy.sha256"
    [ "$(id -u)" = 0 ] && chown root:wheel "$SHARE/tidy.sha256"
    say "tidy: installed $BIN/tidy from $TIDY_SRC"
  else
    say "WARNING: $TIDY_SRC has no \`tidy paths\` command; not copied (approved leftovers wait until it is)"
  fi
else
  say "WARNING: no tidy at $TIDY_SRC; not copied (approved leftovers wait until it is; set TIDY_BIN=<path> to pick one)"
fi

# 5. config.json: created when missing, never overwritten. Observe mode.
if [ ! -e "$DATA/config.json" ]; then
  IFS=',' read -ra pairs <<< "$USERS"
  uid_list=""
  for pair in "${pairs[@]}"; do uid_list="$uid_list${uid_list:+, }${pair%%:*}"; done
  printf '{"emergency_mode": "observe", "allowed_uids": [%s], "watched_uids": [%s]}\n' "$uid_list" "$uid_list" > "$DATA/config.json"
  say "created config.json (emergency response: observe; accounts: $uid_list)"
else
  say "kept the existing config.json"
fi
chmod 640 "$DATA/config.json"
[ "$(id -u)" = 0 ] && chown root:admin "$DATA/config.json"
"$LIBEXEC/celadord" check-config --data-dir "$DATA" || fail "config.json is not valid (see above); the daemon would keep its defaults"

if [ "$DRY" = 1 ]; then
  verify_tree
  run launchctl bootstrap system "$PLIST"
  for uid in $(gui_uids); do run launchctl bootstrap "gui/$uid" "$TRAY_PLIST"; done
  say "dry run OK: every check passed (nothing was loaded)"
  exit 0
fi

# 6. Load it and check who can talk to it.
launchctl bootstrap system "$PLIST"
for i in $(seq 1 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
verify_tree
IFS=',' read -ra pairs <<< "$USERS"
for pair in "${pairs[@]}"; do
  name="${pair#*:}"
  if sudo -u "$name" "$BIN/celador" status >/dev/null 2>&1; then
    say "$name can talk to Celador"
  else
    fail "$name cannot talk to Celador: $(sudo -u "$name" "$BIN/celador" status 2>&1 | tail -1)"
  fi
done
if sudo -u nobody "$BIN/celador" status >/dev/null 2>&1; then
  fail "user nobody could talk to Celador; the caller check is not working"
fi
say "an unlisted user (nobody) is refused"
# 7. Start Celador.app in every logged-in account (the others get it at
# their next login). With --login it stays out if Celador is off.
for uid in $(gui_uids); do
  if launchctl bootstrap "gui/$uid" "$TRAY_PLIST" 2>/dev/null || launchctl kickstart "gui/$uid/$TRAY_LABEL" 2>/dev/null; then
    say "Celador.app started for user $uid"
  else
    say "WARNING: could not start Celador.app for user $uid (it starts at the next login)"
  fi
done
say "installed. Emergency response: $(sudo -u "$BUILD_USER" "$BIN/celador" --json status | sed -n 's/.*"mode":"\([a-z]*\)".*/\1/p' | head -1). Check with: celador status"
