#!/bin/zsh
# Build dist/AppNetMap.app, signed ad hoc for use on this Mac.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ! -f Resources/geoip.bin ]]; then
  src=(data/geoip-src/dbip-country-lite-*.csv.gz(NOn[1]) data/geoip-src/dbip-asn-lite-*.csv.gz(NOn[1]))
  if (( ${#src} != 2 )); then
    echo "GeoIP data is missing. See README.md to download the two DB-IP Lite files into data/geoip-src/." >&2
    exit 1
  fi
  python3 -I scripts/build_geoip.py $src Resources/geoip.bin
fi

[[ -d Resources/AppIcon.icon && -f Resources/AppIcon.icns ]] || swift scripts/make_icon.swift
swift build -c release
app=dist/AppNetMap.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$(swift build -c release --show-bin-path)/AppNetMap" "$app/Contents/MacOS/"
cp Resources/geoip.bin Resources/world.json Resources/AppIcon.icns "$app/Contents/Resources/"
cp Resources/Info.plist "$app/Contents/"
# Icon Composer icon for macOS 26+ (Assets.car); the hand-drawn .icns covers macOS 14 and 15.
icons=$(mktemp -d)
xcrun actool Resources/AppIcon.icon --compile "$icons" --platform macosx --minimum-deployment-target 14.0 \
  --app-icon AppIcon --output-partial-info-plist "$icons/partial.plist" >/dev/null
cp "$icons/Assets.car" "$app/Contents/Resources/"
rm -rf "$icons"
codesign --force --sign - "$app"
echo "Built $app"
