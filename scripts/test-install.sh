#!/bin/bash
# The install script's dry-run checks (SPEC "Tests and verification"): in a
# temp folder, as the normal user, no sudo, nothing loaded.
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/celador-install-test.XXXXXX")"
trap 'rm -rf "$T"' EXIT
I="$REPO/scripts/install.sh"
pass=0; failn=0
ME="$(id -un)"; MYUID="$(id -u)"
ok() { echo "PASS $1"; pass=$((pass+1)); }
bad() { echo "FAIL $1"; failn=$((failn+1)); }
expect_ok() { local n="$1"; shift; if out="$("$@" 2>&1)"; then ok "$n"; else bad "$n: $out"; fi; }
expect_fail() { local n="$1" want="$2"; shift 2; if out="$("$@" 2>&1)"; then bad "$n (it passed)"; elif grep -q "$want" <<<"$out"; then ok "$n: $(grep -o "STOP: .*" <<<"$out" | head -1)"; else bad "$n: unexpected: $out"; fi; }

# A fake tidy with the `paths` command (the real one is per account).
mkdir -p "$T/bin"
printf '#!/bin/sh\n[ "$1 $2" = "paths list" ] && echo "[]" && exit 0\nexit 2\n' > "$T/bin/tidy"
chmod 755 "$T/bin/tidy"
printf '#!/bin/sh\necho "unknown command $1" >&2\nexit 2\n' > "$T/bin/oldtidy"
chmod 755 "$T/bin/oldtidy"
export TIDY_BIN="$T/bin/tidy"
expect_ok "a clean dry run passes" "$I" --dry-run --prefix "$T/a"
if grep -q "\"allowed_uids\": \[$MYUID\]" "$T/a/Library/Application Support/Celador/config.json"; then ok "by default a new config.json allows the invoking account ($ME, $MYUID)"; else bad "default accounts: $(cat "$T/a/Library/Application Support/Celador/config.json")"; fi
out="$("$I" --dry-run --prefix "$T/a" 2>&1)"
if grep -q "account $ME ($MYUID) exists" <<<"$out"; then ok "an update takes its accounts from config.json"; else bad "update accounts: $out"; fi
if cmp -s "$T/a/usr/local/bin/tidy" "$T/bin/tidy"; then ok "tidy is copied to /usr/local/bin/tidy"; else bad "tidy was not copied"; fi
chmod 777 "$T/a/usr/local/bin/tidy"
expect_fail "a tidy anyone can write is rejected" "wrong mode on .*tidy: 777" "$I" --verify-only --prefix "$T/a"
chmod 755 "$T/a/usr/local/bin/tidy"
out="$(TIDY_BIN="$T/bin/oldtidy" "$I" --dry-run --prefix "$T/e" 2>&1)"
if grep -q "has no .tidy paths. command" <<<"$out" && [ ! -e "$T/e/usr/local/bin/tidy" ]; then ok "a tidy without \`paths\` is not copied (warning, install goes on)"; else bad "an old tidy: $out"; fi
A="$T/a/Applications/Celador.app"
if [ -x "$A/Contents/MacOS/Celador" ] && [ "$(plutil -extract LSUIElement raw "$A/Contents/Info.plist")" = true ]; then ok "Celador.app is installed in /Applications with LSUIElement (no Dock icon)"; else bad "Celador.app missing or without LSUIElement"; fi
if codesign --verify --strict "$A" 2>/dev/null; then ok "Celador.app's signature verifies ($(codesign -dv "$A" 2>&1 | sed -n 's/^Signature=//p'))"; else bad "Celador.app's signature doesn't verify"; fi
TP="$T/a/Library/LaunchAgents/ai.elier.celador-tray.plist"
if [ "$(plutil -extract ProgramArguments.0 raw "$TP")" = "/Applications/Celador.app/Contents/MacOS/Celador" ] && [ "$(plutil -extract ProgramArguments.1 raw "$TP")" = "--login" ] && [ "$(plutil -extract KeepAlive.SuccessfulExit raw "$TP")" = false ] && [ "$(plutil -extract RunAtLoad raw "$TP")" = true ]; then ok "the LaunchAgent starts the app at login with --login, restarts it only after a crash"; else bad "the LaunchAgent plist is wrong: $(plutil -p "$TP")"; fi
chmod 777 "$A"
expect_fail "an app anyone can write is rejected" "wrong mode on .*Celador.app: 777" "$I" --verify-only --prefix "$T/a"
chmod 755 "$A"
chmod 666 "$TP"
expect_fail "a LaunchAgent anyone can write is rejected" "wrong mode on .*celador-tray.plist: 666" "$I" --verify-only --prefix "$T/a"
chmod 644 "$TP"
expect_fail "an unknown user id is rejected" "no account with user id 599" "$I" --dry-run --prefix "$T/b" --users "$MYUID:$ME,599:ghost"
expect_fail "a user id with another name is rejected" "is '$ME', not 'not$ME'" "$I" --dry-run --prefix "$T/c" --users "$MYUID:not$ME"
expect_fail "a user not in admin is rejected" "not in the admin group" "$I" --dry-run --prefix "$T/d" --users "-2:nobody"

D="$T/a/Library/Application Support/Celador"
chmod 777 "$D"
expect_fail "a data folder with the wrong mode is rejected" "wrong mode on .*Celador: 777" "$I" --verify-only --prefix "$T/a"
chmod 750 "$D"
python3 -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])" "$T/a/var/run/celador.sock"
chmod 666 "$T/a/var/run/celador.sock"
expect_fail "a socket with the wrong mode is rejected" "wrong mode on .*celador.sock: 666" "$I" --verify-only --prefix "$T/a"
chmod 660 "$T/a/var/run/celador.sock"
expect_ok "the right modes pass" "$I" --verify-only --prefix "$T/a"
chmod 644 "$D/config.json"
expect_fail "a config.json with the wrong mode is rejected" "wrong mode on .*config.json: 644" "$I" --verify-only --prefix "$T/a"

printf '{"emergency_mode": "observe", "runaway_s": 1200}\n' > "$D/config.json"
expect_ok "an update dry run passes" "$I" --dry-run --prefix "$T/a"
if grep -q '"runaway_s": 1200' "$D/config.json"; then ok "an update never overwrites config.json"; else bad "config.json was overwritten: $(cat "$D/config.json")"; fi
printf '{"emergency_mode": "kill"}\n' > "$D/config.json"
expect_fail "an invalid config.json stops the install" "config.json is not valid" "$I" --dry-run --prefix "$T/a"

C="$T/a/usr/local/share/celador/catalog.json"
if cmp -s "$C" "$REPO/catalog/catalog.json"; then ok "catalog.json is installed in /usr/local/share/celador"; else bad "catalog.json was not installed: $C"; fi
chmod 666 "$C"
expect_fail "a catalog.json anyone can write is rejected" "wrong mode on .*catalog.json: 666" "$I" --verify-only --prefix "$T/a"
chmod 644 "$C"
printf '{"emergency_mode": "observe"}\n' > "$D/config.json"
echo '{"entries":[]}' > "$C"
expect_ok "an update dry run replaces catalog.json" "$I" --dry-run --prefix "$T/a"
if cmp -s "$C" "$REPO/catalog/catalog.json"; then ok "an update brings the new catalog.json"; else bad "catalog.json not replaced on update"; fi
cp "$REPO/catalog/catalog.json" "$T/good.json"
printf '{"entries":[{"id":"x","what":"y","tier":"typical","match":{"pth":"/x"}}]}' > "$T/bad.json"
expect_ok "celadord check-catalog accepts the shipped catalog" "$REPO/target/release/celadord" check-catalog "$T/good.json"
if out="$("$REPO/target/release/celadord" check-catalog "$T/bad.json" 2>&1)"; then bad "a catalog with a typo passed"; else ok "a catalog with a typo is refused: $out"; fi

# uninstall.sh against dry-run install trees.
U="$REPO/scripts/uninstall.sh"
if [ -f "$T/a/usr/local/share/celador/tidy.sha256" ]; then ok "install records the hash of the tidy it copied"; else bad "no tidy.sha256 after install"; fi
: > "$D/off"
out="$("$U" --dry-run --prefix "$T/a" 2>&1)"
if grep -q "would run: sudo -u .*celador quit" <<<"$out" && [ "$(grep -n 'celador quit' <<<"$out" | head -1 | cut -d: -f1)" -lt "$(grep -n 'bootout system' <<<"$out" | head -1 | cut -d: -f1)" ]; then ok "uninstall quits Celador (resuming what it suspended) before unloading the daemon"; else bad "uninstall order: $out"; fi
if grep -q "bootout gui/$MYUID/ai.elier.celador-tray" <<<"$out"; then ok "uninstall stops Celador.app in the configured account"; else bad "uninstall app bootout: $out"; fi
left=""
for p in usr/local/libexec/celadord usr/local/bin/celador usr/local/bin/tidy Library/LaunchDaemons/ai.elier.celador.plist Library/LaunchAgents/ai.elier.celador-tray.plist Applications/Celador.app usr/local/share/celador "Library/Application Support/Celador/off"; do
  [ -e "$T/a/$p" ] && left="$left $p"
done
if [ -z "$left" ]; then ok "uninstall removes the binaries, the app, the plists, the catalog, its tidy copy and the off flag"; else bad "uninstall left:$left"; fi
if [ -f "$D/config.json" ] && [ -d "$D" ]; then ok "uninstall keeps the data folder and config.json"; else bad "uninstall removed the data folder without --purge"; fi
expect_ok "a reinstall after uninstall passes" "$I" --dry-run --prefix "$T/a"
printf '#!/bin/sh\necho someone else\n' > "$T/a/usr/local/bin/tidy"
out="$("$U" --dry-run --prefix "$T/a" 2>&1)"
if [ -e "$T/a/usr/local/bin/tidy" ] && grep -q "kept .*tidy: it isn't the copy" <<<"$out"; then ok "uninstall keeps a tidy that isn't install.sh's copy"; else bad "a replaced tidy: $out"; fi
"$U" --dry-run --prefix "$T/a" --purge >/dev/null 2>&1
if [ ! -e "$D" ]; then ok "uninstall --purge removes the data folder"; else bad "--purge left $D"; fi

echo "install dry-run checks: $pass passed, $failn failed"
[ "$failn" = 0 ]
