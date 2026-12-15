#!/bin/sh
set -eu

REPO="caceresjayder/rusty-vpnclient"
VERSION="${RUSTY_VPNCLIENT_VERSION:-latest}"
BIN_ONLY="${RUSTY_VPNCLIENT_BIN_ONLY:-0}"
INSTALL_DIR="${RUSTY_VPNCLIENT_INSTALL_DIR:-$HOME/.local/bin}"

log() {
    printf '%s\n' "[rusty-vpnclient-install] $*"
}

err() {
    printf '%s\n' "[rusty-vpnclient-install] ERROR: $*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "required command '$1' was not found in PATH"
}

verify_sha256() {
    sums_file="$1"
    tarball_name="$2"
    tarball_path="$3"

    expected="$(awk -v name="$tarball_name" '$2 == name || $2 == ("*" name) { print $1; exit }' "$sums_file")"
    if [ -z "$expected" ]; then
        err "checksum for '$tarball_name' was not found in SHA256SUMS.txt"
    fi

    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$tarball_path" | awk '{ print $1 }')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$tarball_path" | awk '{ print $1 }')"
    else
        err "neither 'sha256sum' nor 'shasum' is available to verify the download"
    fi

    if [ "$actual" != "$expected" ]; then
        err "SHA-256 verification failed for $tarball_name (expected $expected, got $actual)"
    fi
    log "Verified SHA-256 checksum ($actual)."
}

need_cmd curl
need_cmd tar
need_cmd awk

OS="$(uname -s)"
if [ "$OS" != "Linux" ]; then
    err "rusty-vpnclient only supports Linux (detected OS: $OS)"
fi

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64)
        TARGET="x86_64-unknown-linux-gnu"
        ;;
    aarch64|arm64)
        TARGET="aarch64-unknown-linux-gnu"
        ;;
    *)
        err "unsupported CPU architecture '$ARCH' (supported: x86_64, aarch64)"
        ;;
esac

if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    case "$VERSION" in
        v*) TAG="$VERSION" ;;
        *) TAG="v${VERSION}" ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

TARBALL="rusty-vpnclient-${TARGET}.tar.gz"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM HUP

log "Downloading ${TARBALL} (${VERSION}) from ${REPO}..."
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/${TARBALL}" -o "${TMPDIR}/${TARBALL}"
curl --proto '=https' --tlsv1.2 -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"

verify_sha256 "${TMPDIR}/SHA256SUMS.txt" "$TARBALL" "${TMPDIR}/${TARBALL}"

tar -xzf "${TMPDIR}/${TARBALL}" -C "$TMPDIR"
BIN="${TMPDIR}/rusty-vpnclient"
if [ ! -f "$BIN" ]; then
    err "extracted archive did not contain expected 'rusty-vpnclient' binary"
fi
chmod +x "$BIN"

if [ "$BIN_ONLY" = "1" ]; then
    mkdir -p "$INSTALL_DIR"
    cp "$BIN" "${INSTALL_DIR}/rusty-vpnclient"
    chmod 0755 "${INSTALL_DIR}/rusty-vpnclient"
    log "Installed binary only to ${INSTALL_DIR}/rusty-vpnclient"
    log "To finish setting up daemon + UI + tray later, run: sudo ${INSTALL_DIR}/rusty-vpnclient install"
    exit 0
fi

if [ "$(id -u)" -eq 0 ]; then
    if [ -n "${SUDO_USER:-}" ]; then
        "$BIN" install --user "$SUDO_USER"
    else
        "$BIN" install
    fi
else
    need_cmd sudo
    TARGET_UID="$(id -u)"
    log "Running unified installer with sudo (installs /usr/local/bin/rusty-vpnclient, daemon, UI launcher, and GNOME top-bar tray)..."
    if [ -r /dev/tty ]; then
        # Intentionally attach /dev/tty to sudo's own stdin so `curl ... | sh` can prompt for a password.
        # shellcheck disable=SC2024
        sudo "$BIN" install --user "$TARGET_UID" </dev/tty
    else
        sudo "$BIN" install --user "$TARGET_UID"
    fi
fi

log "Installation complete! Launch 'rusty-vpnclient ui' or click the Rusty VPNClient icon in your GNOME top bar."
