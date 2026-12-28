#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
BUILD_APP="$ROOT/build/SplitProxy.app"
CONTENTS="$BUILD_APP/Contents"
MACOS_DIR="$CONTENTS/MacOS"
RES_DIR="$CONTENTS/Resources"
ICON_SRC="$ROOT/Resources/AppIcon.icns"

if [ -z "${MIHOMO_SRC:-}" ]; then
  for cand in \
    "$ROOT/Resources/bin/mihomo" \
    "/Applications/SplitProxy.app/Contents/Resources/bin/mihomo" \
    "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo" \
    "/opt/homebrew/bin/mihomo" \
    "/usr/local/bin/mihomo"; do
    if [ -x "$cand" ]; then
      MIHOMO_SRC="$cand"
      break
    fi
  done
fi

if [ -z "${MIHOMO_SRC:-}" ] || [ ! -x "$MIHOMO_SRC" ]; then
  echo "Missing executable mihomo binary. Set MIHOMO_SRC=/path/to/mihomo and retry." >&2
  exit 1
fi

rm -rf "$BUILD_APP"
mkdir -p "$MACOS_DIR" "$RES_DIR/bin" "$RES_DIR/backend" "$RES_DIR/ui"

cp -f "$ROOT/Resources/Info.plist" "$CONTENTS/Info.plist"
cp -f "$ROOT/Resources/UpdatePublicKey" "$RES_DIR/UpdatePublicKey"
cp -f "$ROOT/Resources/backend/server.py" "$RES_DIR/backend/server.py"
cp -f "$ROOT/Resources/backend/splitproxy_selection.py" "$RES_DIR/backend/splitproxy_selection.py"
cp -f "$ROOT/Resources/ui/index.html" "$RES_DIR/ui/index.html"
cp -f "$MIHOMO_SRC" "$RES_DIR/bin/mihomo"
chmod 755 "$RES_DIR/backend/server.py" "$RES_DIR/bin/mihomo"

/usr/bin/clang \
  -O2 -Wall -Wextra -pthread \
  -target arm64-apple-macosx13.0 \
  "$ROOT/Sources/router.c" \
  -o "$RES_DIR/bin/splitproxy-router"
chmod 755 "$RES_DIR/bin/splitproxy-router"

if [ -f "$ICON_SRC" ]; then
  cp -f "$ICON_SRC" "$RES_DIR/AppIcon.icns"
fi

/usr/bin/swiftc \
  -O \
  -target arm64-apple-macosx13.0 \
  -framework Cocoa \
  -framework WebKit \
  -framework ServiceManagement \
  "$ROOT/Sources/AppUpdateEngine.swift" \
  "$ROOT/Sources/AppUpdateController.swift" \
  "$ROOT/Sources/ManagedServices.swift" \
  "$ROOT/Sources/main.swift" \
  -o "$MACOS_DIR/SplitProxy"

chmod 755 "$MACOS_DIR/SplitProxy"
/usr/bin/plutil -lint "$CONTENTS/Info.plist"
/usr/bin/xattr -cr "$BUILD_APP"
/usr/bin/codesign --force --deep --sign - "$BUILD_APP"
/usr/bin/codesign --verify --deep --strict "$BUILD_APP"
echo "Built and signed: $BUILD_APP"
