#!/bin/bash
# Builds MacScanner.app and installs it into ~/Applications.
set -eu
SRC="$(cd "$(dirname "$0")" && pwd)"
APP="$HOME/Applications/MacScanner.app"

echo "==> Building $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$SRC/src/Info.plist"     "$APP/Contents/Info.plist"
cp "$SRC/src/launcher.sh"    "$APP/Contents/MacOS/MacScanner"
cp "$SRC/macscanner.sh"      "$APP/Contents/Resources/macscanner.sh"
chmod +x "$APP/Contents/MacOS/MacScanner" "$APP/Contents/Resources/macscanner.sh"

for i in /System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/FileVaultIcon.icns \
         /System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/GenericApplicationIcon.icns; do
  [ -f "$i" ] && cp "$i" "$APP/Contents/Resources/appicon.icns" && break
done

# Ad-hoc sign so the bundle has a stable identity (not Apple-notarized).
codesign --force --deep -s - "$APP" >/dev/null 2>&1 || true
xattr -dr com.apple.quarantine "$APP" 2>/dev/null || true
touch "$APP"

echo "==> Installed. Launch it from Launchpad or:"
echo "    open \"$APP\""
echo
echo "    Optional, for the ClamAV signature scan:  brew install clamav"
