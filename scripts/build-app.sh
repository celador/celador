#!/bin/bash
# Assemble Celador.app from the release binary, without an Xcode project:
# Info.plist (LSUIElement: no Dock icon), the binary, the icon. Signed with a
# Developer ID Application identity if one is in the keychain, else ad-hoc.
#
#   scripts/build-app.sh [--build] [OUT]      default OUT: target/Celador.app
#   scripts/build-app.sh --icon               regenerate packaging/Celador.icns
#
# --build runs `cargo build --release -j 6 -p celador-app` first.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$REPO/target/release/celador-app"
ICNS="$REPO/packaging/Celador.icns"
OUT="$REPO/target/Celador.app"
BUILD=0
ICON_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --build) BUILD=1 ;;
    --icon) ICON_ONLY=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) OUT="$1" ;;
  esac
  shift
done
say() { echo "build-app: $*"; }

if [ "$BUILD" = 1 ]; then
  CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
  "$CARGO" build --release -j 6 --manifest-path "$REPO/Cargo.toml" -p celador-app >/dev/null
fi
[ -x "$BIN" ] || { echo "build-app: $BIN is missing; run with --build" >&2; exit 1; }

make_icns() {
  local set; set="$(mktemp -d "${TMPDIR:-/tmp}/celador-icon.XXXXXX")/Celador.iconset"
  mkdir -p "$set"
  "$BIN" --render-icon "$set/icon_512x512@2x.png" --size 1024 >/dev/null
  for s in 16 32 128 256 512; do
    sips -z "$s" "$s" "$set/icon_512x512@2x.png" --out "$set/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    [ "$s" = 512 ] || sips -z "$d" "$d" "$set/icon_512x512@2x.png" --out "$set/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$set" -o "$ICNS"
  rm -rf "$(dirname "$set")"
  say "wrote $ICNS"
}
if [ "$ICON_ONLY" = 1 ] || [ ! -f "$ICNS" ]; then make_icns; fi
[ "$ICON_ONLY" = 1 ] && exit 0

VERSION="$("$BIN" --version | awk '{print $2}')"
TMP="$OUT.tmp.$$"
rm -rf "$TMP"
mkdir -p "$TMP/Contents/MacOS" "$TMP/Contents/Resources"
install -m 755 "$BIN" "$TMP/Contents/MacOS/Celador"
cp "$ICNS" "$TMP/Contents/Resources/Celador.icns"
cat > "$TMP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>ai.elier.celador.app</string>
	<key>CFBundleName</key>
	<string>Celador</string>
	<key>CFBundleDisplayName</key>
	<string>Celador</string>
	<key>CFBundleExecutable</key>
	<string>Celador</string>
	<key>CFBundleIconFile</key>
	<string>Celador</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$VERSION</string>
	<key>CFBundleVersion</key>
	<string>$VERSION</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>LSMinimumSystemVersion</key>
	<string>14.0</string>
	<!-- A menu bar app: no Dock icon, no app menu, never the active app. -->
	<key>LSUIElement</key>
	<true/>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSHumanReadableCopyright</key>
	<string>Celador, this Mac's always-on doctor</string>
</dict>
</plist>
EOF
plutil -lint "$TMP/Contents/Info.plist" >/dev/null

# Sign: a Developer ID Application identity if there is one, else ad-hoc.
ID="$(security find-identity -v -p codesigning 2>/dev/null | sed -n 's/.*"\(Developer ID Application: [^"]*\)".*/\1/p' | head -1 || true)"
if [ -n "$ID" ]; then
  codesign --force --options runtime --timestamp --sign "$ID" "$TMP" >/dev/null 2>&1 || { say "signing with $ID failed; signing ad-hoc"; ID=""; }
fi
if [ -z "$ID" ]; then
  codesign --force --sign - "$TMP" >/dev/null 2>&1
  SIGNED="ad-hoc"
else
  SIGNED="$ID"
fi
codesign --verify --strict "$TMP"
rm -rf "$OUT"
mv "$TMP" "$OUT"
say "$OUT ($VERSION, signed: $SIGNED)"
