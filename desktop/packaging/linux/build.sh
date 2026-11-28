#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the Linux app for the host architecture (cgo: WebKitGTK):
#   UI (vite) -> rahyab + rahyab-tun -> .deb, .AppImage, .tar.gz
#
#   desktop/packaging/linux/build.sh [VERSION]
#
# Needs: go, node/npm, gcc, pkg-config, libgtk-3-dev, libwebkit2gtk-4.1-dev,
#        dpkg-deb; curl for appimagetool (skip the AppImage with NO_APPIMAGE=1).
# Env:   UPDATE_KEYS / UPDATE_URLS, SOURCE_URL, OUT (default dist/linux)
#
# Build on the oldest distribution you want to support (CI: Ubuntu 22.04):
# the binaries need its glibc or newer. The AppImage does not bundle
# WebKitGTK (it relies on the system's libwebkit2gtk-4.1, present on
# Ubuntu 22.04+, Debian 12+, Fedora 37+); the .deb declares it.
set -euo pipefail
cd "$(dirname "$0")/../../.."          # repository root
ROOT=$PWD
VERSION=${1:-0.0.0-dev}
OUT=${OUT:-$ROOT/dist/linux}
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
APPIMAGETOOL_URL=https://github.com/AppImage/appimagetool/releases/download/continuous

if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]]; then
  echo "version '$VERSION' must start with x.y.z" >&2; exit 1
fi
GOARCH=$(go env GOARCH)
case "$GOARCH" in
  amd64) DEBARCH=amd64; AIARCH=x86_64 ;;
  arm64) DEBARCH=arm64; AIARCH=aarch64 ;;
  *) echo "unsupported arch $GOARCH" >&2; exit 1 ;;
esac
# Debian versions sort "~" before anything: 0.2.0-beta.1 -> 0.2.0~beta.1
DEBVER=${VERSION/-/\~}

echo "==> UI"
(cd desktop/frontend && { [ -d node_modules ] || npm ci --no-audit --no-fund; } && npm run check && npm run build)

echo "==> linux/$GOARCH"
mkdir -p "$OUT"
BIN="$WORK/bin"; mkdir -p "$BIN"
LDX="-X main.Version=$VERSION -X main.UpdateKeys=${UPDATE_KEYS:-} -X main.UpdateURLs=${UPDATE_URLS:-} -X main.SourceURL=${SOURCE_URL:-}"
(
  cd desktop
  CGO_ENABLED=1 go build -tags gtk3,production -trimpath -ldflags "-s -w $LDX" -o "$BIN/rahyab" .
  # Static and tiny on purpose: it carries a file capability.
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=$VERSION" -o "$BIN/rahyab-tun" ./cmd/rahyab-tun
)
ICON=desktop/icons/appicon.png
DESKTOP=desktop/packaging/linux/rahyab.desktop

echo "==> deb"
DEB="$WORK/deb"
install -Dm755 "$BIN/rahyab"      "$DEB/usr/bin/rahyab"
install -Dm755 "$BIN/rahyab-tun"  "$DEB/usr/lib/rahyab/rahyab-tun"
install -Dm644 "$DESKTOP"         "$DEB/usr/share/applications/rahyab.desktop"
install -Dm644 "$ICON"            "$DEB/usr/share/icons/hicolor/1024x1024/apps/rahyab.png"
install -Dm644 LICENSE            "$DEB/usr/share/doc/rahyab/copyright"
install -Dm644 NOTICE             "$DEB/usr/share/doc/rahyab/NOTICE"
install -Dm644 THIRD_PARTY_LICENSES.txt "$DEB/usr/share/doc/rahyab/THIRD_PARTY_LICENSES.txt"
mkdir -p "$DEB/DEBIAN"
cat > "$DEB/DEBIAN/control" <<CTL
Package: rahyab
Version: $DEBVER
Architecture: $DEBARCH
Maintainer: The Rahyab Authors <dev@rahyab.local>
Section: net
Priority: optional
Depends: libgtk-3-0t64 | libgtk-3-0, libwebkit2gtk-4.1-0, libc6
Recommends: pkexec | policykit-1, systemd-resolved
Installed-Size: $(du -sk "$DEB/usr" | cut -f1)
Homepage: ${SOURCE_URL:-https://github.com/rahyab/rahyab-core}
Description: Cloudflare WARP client with anti-censorship techniques
 Rahyab connects to Cloudflare WARP (MASQUE HTTP/3, HTTP/2 or WireGuard)
 and finds a technique that gets through DPI on the current network.
 System proxy mode needs no privileges. TUN mode uses a small helper with
 CAP_NET_ADMIN, set up by this package for the "rahyab" group.
CTL
# TUN helper. dpkg cannot ship file capabilities, so postinst makes the
# privileged copy: /usr/libexec/rahyab/rahyab-tun, root:rahyab 0750 with
# cap_net_admin, and adds the installing user to the "rahyab" group (TUN mode
# works without a password from the next login). Users outside the group, or
# before that login, get the app's own one-time pkexec install
# (/usr/local/lib/rahyab). Both copies go away with the package.
cat > "$DEB/DEBIAN/postinst" <<'SH'
#!/bin/sh
set -e
case "$1" in
  configure)
    if ! getent group rahyab >/dev/null; then
      groupadd --system rahyab 2>/dev/null || addgroup --system rahyab >/dev/null 2>&1 || true
    fi
    GID=$(getent group rahyab | cut -d: -f3)
    if [ -n "$GID" ] && /usr/lib/rahyab/rahyab-tun install --system --gid "$GID"; then
      U="${SUDO_USER:-}"
      if [ -z "$U" ] && [ -n "${PKEXEC_UID:-}" ]; then
        U=$(getent passwd "$PKEXEC_UID" | cut -d: -f1)
      fi
      if [ -n "$U" ] && [ "$U" != root ] && usermod -aG rahyab "$U" 2>/dev/null; then
        echo "rahyab: $U may use TUN mode without a password after logging in again"
      fi
    else
      echo "rahyab: TUN helper not set up; the app will offer a one-time install" >&2
    fi
    ;;
esac
exit 0
SH
chmod 755 "$DEB/DEBIAN/postinst"
cat > "$DEB/DEBIAN/postrm" <<'SH'
#!/bin/sh
set -e
case "$1" in
  remove|purge)
    rm -f /usr/libexec/rahyab/rahyab-tun /usr/libexec/rahyab/rahyab-tun.new
    rmdir /usr/libexec/rahyab 2>/dev/null || true
    rm -f /usr/local/lib/rahyab/rahyab-tun /usr/local/lib/rahyab/rahyab-tun.new
    rmdir /usr/local/lib/rahyab 2>/dev/null || true ;;
esac
if [ "$1" = purge ] && getent group rahyab >/dev/null; then
  groupdel rahyab 2>/dev/null || delgroup --system rahyab >/dev/null 2>&1 || true
fi
exit 0
SH
chmod 755 "$DEB/DEBIAN/postrm"
dpkg-deb --root-owner-group -Zxz --build "$DEB" "$OUT/rahyab_${DEBVER}_${DEBARCH}.deb" >/dev/null

echo "==> tar.gz"
TGZ="$WORK/rahyab-$VERSION"
install -Dm755 "$BIN/rahyab" "$BIN/rahyab-tun" -t "$TGZ"
install -Dm644 "$DESKTOP" "$ICON" LICENSE NOTICE THIRD_PARTY_LICENSES.txt -t "$TGZ"
mv "$TGZ/appicon.png" "$TGZ/rahyab.png"
tar -C "$WORK" -czf "$OUT/rahyab-$VERSION-linux-$GOARCH.tar.gz" "rahyab-$VERSION"

if [ "${NO_APPIMAGE:-}" != 1 ]; then
  echo "==> AppImage"
  APPDIR="$WORK/Rahyab.AppDir"
  install -Dm755 "$BIN/rahyab" "$BIN/rahyab-tun" -t "$APPDIR/usr/bin"
  install -Dm644 "$DESKTOP" "$APPDIR/rahyab.desktop"
  install -Dm644 "$ICON" "$APPDIR/rahyab.png"
  install -Dm644 "$ICON" "$APPDIR/usr/share/icons/hicolor/1024x1024/apps/rahyab.png"
  install -Dm644 LICENSE NOTICE THIRD_PARTY_LICENSES.txt -t "$APPDIR/usr/share/doc/rahyab"
  ln -s usr/bin/rahyab "$APPDIR/AppRun"
  TOOL="$WORK/appimagetool"
  curl -sSfL --retry 3 -o "$TOOL" "$APPIMAGETOOL_URL/appimagetool-$AIARCH.AppImage"
  chmod +x "$TOOL"
  # Extract-and-run: no FUSE needed on build machines / CI.
  ARCH=$AIARCH APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" --no-appstream "$APPDIR" \
    "$OUT/Rahyab-$VERSION-$AIARCH.AppImage" >/dev/null
fi
ls -lh "$OUT"
