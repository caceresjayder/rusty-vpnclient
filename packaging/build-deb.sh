#!/bin/sh
set -eu

if [ "$#" -ne 4 ]; then
    printf '%s\n' "Usage: $0 <binary-path> <version> <deb-arch> <output-dir>" >&2
    exit 1
fi

BIN_PATH="$1"
VERSION="$2"
DEB_ARCH="$3"
OUT_DIR="$4"

if [ ! -f "$BIN_PATH" ] || [ -L "$BIN_PATH" ]; then
    printf '%s\n' "ERROR: binary not found or is a symlink at $BIN_PATH" >&2
    exit 1
fi

if [ "${#VERSION}" -gt 64 ] || ! printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([~+-][0-9A-Za-z.+~-]+)?$'; then
    printf '%s\n' "ERROR: invalid Debian package version '$VERSION'" >&2
    exit 1
fi

case "$DEB_ARCH" in
    amd64|arm64) ;;
    *)
        printf '%s\n' "ERROR: unsupported Debian architecture '$DEB_ARCH' (expected amd64 or arm64)" >&2
        exit 1
        ;;
esac

for cmd in dpkg-deb install du awk grep; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        printf '%s\n' "ERROR: required command '$cmd' not found" >&2
        exit 1
    fi
done

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT INT TERM HUP

mkdir -p \
    "$STAGE/DEBIAN" \
    "$STAGE/usr/bin" \
    "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/icons/hicolor/scalable/apps" \
    "$STAGE/etc/xdg/autostart" \
    "$STAGE/usr/share/doc/rusty-vpnclient/examples"

install -m 0755 "$BIN_PATH" "$STAGE/usr/bin/rusty-vpnclient"
install -m 0644 assets/logo.svg "$STAGE/usr/share/icons/hicolor/scalable/apps/rusty-vpnclient.svg"
install -m 0644 README.md "$STAGE/usr/share/doc/rusty-vpnclient/README.md"
install -m 0644 LICENSE "$STAGE/usr/share/doc/rusty-vpnclient/LICENSE"
install -m 0644 examples/config.toml "$STAGE/usr/share/doc/rusty-vpnclient/examples/config.toml"

cat > "$STAGE/usr/share/applications/rusty-vpnclient.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Rusty VPNClient
Comment=Multi-provider Linux VPN client with per-app cgroup v2 isolation
Exec=/usr/bin/rusty-vpnclient ui
Icon=rusty-vpnclient
Terminal=false
Categories=Network;System;
StartupWMClass=rusty-vpnclient
EOF
chmod 0644 "$STAGE/usr/share/applications/rusty-vpnclient.desktop"

cat > "$STAGE/etc/xdg/autostart/rusty-vpnclient-tray.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Rusty VPNClient Tray
Comment=Ubuntu GNOME top-bar quick connect widget for Rusty VPNClient
Exec=/usr/bin/rusty-vpnclient tray
Icon=rusty-vpnclient
Terminal=false
Categories=Network;System;
X-GNOME-Autostart-enabled=true
NoDisplay=true
EOF
chmod 0644 "$STAGE/etc/xdg/autostart/rusty-vpnclient-tray.desktop"

INSTALLED_KB="$(du -sk "$STAGE" | awk '{ print $1 }')"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: rusty-vpnclient
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: Jayder Caceres <caceresjayder@gmail.com>
Homepage: https://github.com/caceresjayder/rusty-vpnclient
Depends: libc6, nftables, iproute2
Recommends: systemd, policykit-1 | pkexec
Installed-Size: ${INSTALLED_KB}
Description: Pure-Rust multi-provider Linux VPN client with per-app isolation
 Rusty VPNClient unifies FortiGate SSL-VPN, WireGuard (boringtun), Cisco
 AnyConnect, Palo Alto GlobalProtect, and F5 BIG-IP APM behind a single
 native binary using cgroup v2, nftables kill-switch rules, and policy routing.
EOF
chmod 0644 "$STAGE/DEBIAN/control"

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -eu

UNIT_PATH="/etc/systemd/system/rusty-vpnclient.service"

if [ "${1:-}" = "configure" ]; then
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q /usr/share/applications || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q -t /usr/share/icons/hicolor || true
    fi

    if [ "${RUSTY_VPNCLIENT_UPDATED_BY_UPDATER:-0}" = "1" ] && [ -f "$UNIT_PATH" ]; then
        exit 0
    fi

    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        if [ -f "$UNIT_PATH" ]; then
            # Preserve existing daemon unit's --allowed-uid/--allowed-gid configuration on upgrade.
            systemctl daemon-reload || true
            systemctl try-restart rusty-vpnclient.service || true
        else
            TARGET_USER="${SUDO_USER:-${PKEXEC_UID:-}}"
            if [ -n "$TARGET_USER" ]; then
                /usr/bin/rusty-vpnclient install-daemon \
                    --binary /usr/bin/rusty-vpnclient \
                    --no-copy-binary \
                    --user "$TARGET_USER"
            fi
        fi
    fi
fi
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -eu

case "${1:-}" in
    remove)
        if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
            if systemctl is-active --quiet rusty-vpnclient.service; then
                systemctl stop rusty-vpnclient.service
            fi
            if systemctl is-enabled --quiet rusty-vpnclient.service; then
                systemctl disable rusty-vpnclient.service
            fi
        fi
        ;;
esac
EOF
chmod 0755 "$STAGE/DEBIAN/prerm"

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -eu

case "${1:-}" in
    remove)
        if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
            systemctl daemon-reload || true
        fi
        ;;
    purge)
        rm -f /etc/systemd/system/rusty-vpnclient.service
        rm -f /etc/polkit-1/rules.d/50-rusty-vpnclient.rules
        if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
            systemctl daemon-reload || true
        fi
        ;;
esac
EOF
chmod 0755 "$STAGE/DEBIAN/postrm"

mkdir -p "$OUT_DIR"
find "$STAGE" -type d -exec chmod 0755 {} +
OUT_DEB="${OUT_DIR}/rusty-vpnclient_${VERSION}_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT_DEB"
dpkg-deb --info "$OUT_DEB"
dpkg-deb --contents "$OUT_DEB"
