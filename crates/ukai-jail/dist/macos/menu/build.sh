#!/bin/sh
set -eu
cd "$(dirname "$0")"
parent="${1:-$HOME/Library/Developer/Ukai}"
app="$parent/Ukai Menu.app"
test -x "$parent/Ukai.app/Contents/MacOS/ukai"
if test -e "$app"; then echo "Destination already exists: $app" >&2; exit 1; fi
mkdir -p "$app/Contents/MacOS"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>UkaiMenu</string>
<key>CFBundleIdentifier</key><string>com.monocursive.ouroboros.menu</string>
<key>CFBundleName</key><string>Ukai Menu</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST
xcrun swiftc -swift-version 6 -O main.swift -o "$app/Contents/MacOS/UkaiMenu"
codesign --sign "${UKAI_MENU_IDENTITY:--}" --timestamp=none "$app"
codesign --verify --strict "$app"
