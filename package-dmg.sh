#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
"$ROOT/build.sh"

APP_PATH="$ROOT/build/SplitProxy.app"
PLIST="$APP_PATH/Contents/Info.plist"
VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$PLIST")"
ARCH="arm64"

DIST_DIR="$ROOT/dist"
mkdir -p "$DIST_DIR"
DMG_NAME="SplitProxy-v${VER}-${ARCH}.dmg"
DMG_PATH="$DIST_DIR/$DMG_NAME"
STAGING_DIR="$(mktemp -d "${TMPDIR:-/tmp}/splitproxy-dmg.XXXXXX")"
trap 'rm -rf "$STAGING_DIR"' EXIT

cp -R "$APP_PATH" "$STAGING_DIR/SplitProxy.app"
ln -s /Applications "$STAGING_DIR/Applications"

rm -f "$DMG_PATH"
/usr/bin/hdiutil create \
  -volname "SplitProxy" \
  -srcfolder "$STAGING_DIR" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

echo "Packaged: $DMG_PATH"
shasum -a 256 "$DMG_PATH"
ls -lh "$DMG_PATH"
