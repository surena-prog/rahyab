#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the macOS app on macOS (cgo: WebKit/Cocoa):
#   UI (vite) -> universal Rahyab (arm64 + amd64) -> Rahyab.app -> .dmg + .zip
#
#   desktop/packaging/macos/build.sh [VERSION]
#
# Needs: Xcode command line tools, go, node/npm.
# Env:   UPDATE_KEYS / UPDATE_URLS, SOURCE_URL, OUT (default dist/macos)
#
# The app is ad-hoc signed only (no Apple Developer ID, not notarized):
# on first start users right-click it and choose Open, or run
#   xattr -dr com.apple.quarantine /Applications/Rahyab.app
# This version supports the system proxy mode; TUN mode comes later.
set -euo pipefail
cd "$(dirname "$0")/../../.."          # repository root
ROOT=$PWD
VERSION=${1:-0.0.0-dev}
OUT=${OUT:-$ROOT/dist/macos}
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

if ! [[ "$VERSION" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
  echo "version '$VERSION' must start with x.y.z" >&2; exit 1
fi
SHORT="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}"

echo "==> UI"
(cd desktop/frontend && { [ -d node_modules ] || npm ci --no-audit --no-fund; } && npm run check && npm run build)

LDX="-X main.Version=$VERSION -X main.UpdateKeys=${UPDATE_KEYS:-} -X main.UpdateURLs=${UPDATE_URLS:-} -X main.SourceURL=${SOURCE_URL:-}"
export MACOSX_DEPLOYMENT_TARGET=12.0
for ARCH in arm64 amd64; do
  echo "==> darwin/$ARCH"
  (cd desktop && CGO_ENABLED=1 GOOS=darwin GOARCH=$ARCH \
    go build -tags production -trimpath -ldflags "-s -w $LDX" -o "$WORK/rahyab-$ARCH" .)
done

echo "==> Rahyab.app"
APP="$WORK/Rahyab.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
lipo -create -output "$APP/Contents/MacOS/Rahyab" "$WORK/rahyab-arm64" "$WORK/rahyab-amd64"
sed -e "s/@SHORT@/$SHORT/" -e "s/@VERSION@/$VERSION/" desktop/packaging/macos/Info.plist.in > "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist"
ICONSET="$WORK/rahyab.iconset"; mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s desktop/icons/appicon.png --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  sips -z $((s*2)) $((s*2)) desktop/icons/appicon.png --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/rahyab.icns"
cp LICENSE NOTICE THIRD_PARTY_LICENSES.txt "$APP/Contents/Resources/"
# Ad-hoc signature: required for arm64, keeps the bundle consistent.
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"
lipo -info "$APP/Contents/MacOS/Rahyab"

mkdir -p "$OUT"
echo "==> zip + dmg"
ditto -c -k --keepParent "$APP" "$OUT/Rahyab-$VERSION-macos-universal.zip"
DMG="$WORK/dmg"; mkdir -p "$DMG"
cp -R "$APP" "$DMG/"
ln -s /Applications "$DMG/Applications"
cp LICENSE "$DMG/LICENSE.txt"
hdiutil create -volname "Rahyab $VERSION" -srcfolder "$DMG" -ov -format UDZO \
  "$OUT/Rahyab-$VERSION-macos-universal.dmg" >/dev/null
ls -lh "$OUT"
