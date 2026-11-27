#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the Windows app on Linux (no Windows, no Wails CLI needed):
#   UI (vite) -> resources (.syso) -> rahyab.exe + rahyab-tun.exe -> NSIS installer + portable zip
#
#   desktop/packaging/windows/build.sh [VERSION] [ARCH...]     e.g.  build.sh 0.2.0 amd64 arm64
#
# Needs: go, node/npm, curl, unzip, zip, makensis (apt: nsis).
# Env:   UPDATE_KEYS / UPDATE_URLS (catalog update signing), SOURCE_URL (shown in About),
#        OUT (default dist/windows)
set -euo pipefail
cd "$(dirname "$0")/../../.."          # repository root
ROOT=$PWD
VERSION=${1:-0.0.0-dev}; shift || true
ARCHS=("${@:-amd64}")
OUT=${OUT:-$ROOT/dist/windows}
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT

# Wintun: pinned release, verified by checksum (https://www.wintun.net).
WINTUN_URL=https://www.wintun.net/builds/wintun-0.14.1.zip
WINTUN_SHA256=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
# WebView2 Evergreen bootstrapper (Microsoft-signed; only run when WebView2 is missing).
WEBVIEW2_URL="https://go.microsoft.com/fwlink/p/?LinkId=2124703"

if ! [[ "$VERSION" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
  echo "version '$VERSION' must start with x.y.z" >&2; exit 1
fi
NUMERIC="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.${BASH_REMATCH[3]}.0"

echo "==> UI"
(cd desktop/frontend && { [ -d node_modules ] || npm ci --no-audit --no-fund; } && npm run check && npm run build)

echo "==> third-party downloads"
curl -sSfL --retry 3 -o "$WORK/wintun.zip" "$WINTUN_URL"
echo "$WINTUN_SHA256  $WORK/wintun.zip" | sha256sum -c -
curl -sSfL --retry 3 -o "$WORK/MicrosoftEdgeWebview2Setup.exe" "$WEBVIEW2_URL"

mkdir -p "$OUT"
LDX="-X main.Version=$VERSION -X main.UpdateKeys=${UPDATE_KEYS:-} -X main.UpdateURLs=${UPDATE_URLS:-} -X main.SourceURL=${SOURCE_URL:-}"
for ARCH in "${ARCHS[@]}"; do
  echo "==> windows/$ARCH"
  STAGE="$WORK/stage-$ARCH"; mkdir -p "$STAGE"
  (
    cd desktop
    trap 'rm -f rsrc_windows_*.syso cmd/rahyab-tun/rsrc_windows_*.syso' EXIT
    go run ./cmd/mksyso -arch "$ARCH" -version "$VERSION" -out "rsrc_windows_$ARCH.syso"
    go run ./cmd/mksyso -arch "$ARCH" -version "$VERSION" -desc "Rahyab TUN helper" \
      -original rahyab-tun.exe -out "cmd/rahyab-tun/rsrc_windows_$ARCH.syso"
    GOOS=windows GOARCH=$ARCH CGO_ENABLED=0 go build -tags production -trimpath \
      -ldflags "-s -w -H windowsgui $LDX" -o "$STAGE/rahyab.exe" .
    GOOS=windows GOARCH=$ARCH CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X main.Version=$VERSION" -o "$STAGE/rahyab-tun.exe" ./cmd/rahyab-tun
  )
  unzip -p "$WORK/wintun.zip" "wintun/bin/$ARCH/wintun.dll" > "$STAGE/wintun.dll"
  cp LICENSE "$STAGE/LICENSE.txt"; cp NOTICE "$STAGE/NOTICE.txt"; cp THIRD_PARTY_LICENSES.txt "$STAGE/"
  # Windows Notepad copes with LF, but CRLF reads better everywhere.
  sed -i 's/\r*$/\r/' "$STAGE"/*.txt

  (cd "$STAGE" && zip -q9 "$OUT/rahyab-$VERSION-windows-$ARCH-portable.zip" \
    rahyab.exe rahyab-tun.exe wintun.dll LICENSE.txt NOTICE.txt THIRD_PARTY_LICENSES.txt)

  cp "$WORK/MicrosoftEdgeWebview2Setup.exe" "$STAGE/"
  (cd desktop/packaging/windows && makensis -V2 -WX \
    -DVERSION="$VERSION" -DVERSION_NUMERIC="$NUMERIC" -DARCH="$ARCH" -DSRCDIR="$STAGE" \
    -DOUTFILE="$OUT/rahyab-$VERSION-windows-$ARCH-setup.exe" installer.nsi)
done
ls -lh "$OUT"
