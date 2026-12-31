#!/bin/sh
set -eu

REPO="caceresjayder/rusty-vpnclient"
VERSION="${RUSTY_VPNCLIENT_VERSION:-latest}"
BIN_ONLY="${RUSTY_VPNCLIENT_BIN_ONLY:-0}"
INSTALL_DIR="${RUSTY_VPNCLIENT_INSTALL_DIR:-$HOME/.local/bin}"
ALLOW_UNSIGNED="${RUSTY_VPNCLIENT_ALLOW_UNSIGNED:-0}"

log() {
    printf '%s\n' "[rusty-vpnclient-install] $*"
}

warn() {
    printf '%s\n' "[rusty-vpnclient-install] WARNING: $*" >&2
}

err() {
    printf '%s\n' "[rusty-vpnclient-install] ERROR: $*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "required command '$1' was not found in PATH"
}

validate_version() {
    ver="$1"
    if [ "$ver" = "latest" ]; then
        return 0
    fi
    if [ "${#ver}" -gt 64 ]; then
        err "invalid RUSTY_VPNCLIENT_VERSION '${ver}' (too long)"
    fi
    case "$ver" in
        */*|*\\*|*..*|*\?*|*\#*|*[[:space:]]*)
            err "invalid RUSTY_VPNCLIENT_VERSION '${ver}' (disallowed characters)"
            ;;
    esac
    if ! printf '%s\n' "$ver" | grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z.-]+)?$'; then
        err "invalid RUSTY_VPNCLIENT_VERSION '${ver}' (expected 'latest' or SemVer tag)"
    fi
}

verify_sha256() {
    sums_file="$1"
    tarball_name="$2"
    tarball_path="$3"

    expected="$(awk -v name="$tarball_name" '
        {
            line = $0
            sub(/\r$/, "", line)
            sub(/^[[:space:]]+/, "", line)
            if (line == "" || substr(line, 1, 1) == "#") next
            sp = match(line, /[[:space:]]+/)
            if (sp == 0) next
            hash = substr(line, 1, sp - 1)
            file = substr(line, sp + RLENGTH)
            sub(/^[[:space:]]+/, "", file)
            sub(/[[:space:]]+$/, "", file)
            sub(/^\*/, "", file)
            sub(/^\.\//, "", file)
            if (file == "") next
            if (seen[file]++) {
                dup = 1
                print "__DUPLICATE__" file
                exit 2
            }
            if (file == name) {
                if (hash !~ /^[0-9A-Fa-f]{64}$/) {
                    print "__BADHEX__" hash
                    exit 3
                }
                found = tolower(hash)
            }
        }
        END {
            if (!dup && found != "") print found
        }
    ' "$sums_file")" || {
        rc=$?
        case "$expected" in
            __DUPLICATE__*)
                err "duplicate entry '${expected#__DUPLICATE__}' in SHA256SUMS.txt"
                ;;
            __BADHEX__*)
                err "invalid SHA-256 hex digest in SHA256SUMS.txt for $tarball_name"
                ;;
            *)
                err "failed parsing SHA256SUMS.txt (exit $rc)"
                ;;
        esac
    }

    if [ -z "$expected" ]; then
        err "checksum for '$tarball_name' was not found in SHA256SUMS.txt"
    fi

    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$tarball_path" | awk '{ print tolower($1) }')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$tarball_path" | awk '{ print tolower($1) }')"
    else
        err "neither 'sha256sum' nor 'shasum' is available to verify the download"
    fi

    case "$actual" in
        *[!0-9a-f]*)
            err "computed checksum '$actual' is not valid hex"
            ;;
    esac
    if [ "${#actual}" -ne 64 ]; then
        err "computed checksum '$actual' does not have length 64"
    fi

    if [ "$actual" != "$expected" ]; then
        err "SHA-256 verification failed for $tarball_name (expected $expected, got $actual)"
    fi
    log "Verified SHA-256 checksum ($actual)."
}

verify_provenance() {
    tarball_path="$1"
    tag="$2"
    gh_bin=""
    if [ -x /usr/bin/gh ]; then
        gh_bin="/usr/bin/gh"
    elif [ -x /usr/local/bin/gh ]; then
        gh_bin="/usr/local/bin/gh"
    fi

    if [ -n "$gh_bin" ] && "$gh_bin" attestation --help >/dev/null 2>&1; then
        log "Verifying GitHub build-provenance attestation via ${gh_bin} (ref: refs/tags/${tag})..."
        if ! "$gh_bin" attestation verify "$tarball_path" \
            --repo "$REPO" \
            --signer-workflow "${REPO}/.github/workflows/release.yml" \
            --source-ref "refs/tags/${tag}"; then
            err "GitHub build-provenance attestation verification failed for $tarball_path"
        fi
        log "Verified GitHub build-provenance attestation."
        return 0
    fi

    if [ "$ALLOW_UNSIGNED" = "1" ]; then
        warn "gh CLI with 'attestation verify' is unavailable; continuing WITHOUT provenance verification due to RUSTY_VPNCLIENT_ALLOW_UNSIGNED=1"
        return 0
    fi

    err "refusing unverified download: trusted GitHub CLI (/usr/bin/gh or /usr/local/bin/gh with 'attestation verify') is required to verify build provenance (set RUSTY_VPNCLIENT_ALLOW_UNSIGNED=1 to explicitly opt out)"
}

check_archive_safe() {
    archive_path="$1"
    if ! tar -tzf "$archive_path" | awk '
        {
            p = $0
            if (substr(p, 1, 1) == "/") { bad = 1; exit 1 }
            if (p == ".." || index(p, "../") == 1 || index(p, "/../") > 0 || substr(p, length(p) - 2) == "/..") {
                bad = 1
                exit 1
            }
        }
        END { if (bad) exit 1 }
    '; then
        err "archive contains unsafe absolute or parent-traversal paths"
    fi
    if ! tar -tvzf "$archive_path" | awk '
        {
            t = substr($1, 1, 1)
            if (t != "-" && t != "d") { bad = 1; exit 1 }
        }
        END { if (bad) exit 1 }
    '; then
        err "archive contains disallowed symlink, hardlink, or special file entries"
    fi
}

need_cmd curl
need_cmd tar
need_cmd awk
need_cmd grep
need_cmd find
need_cmd mktemp

validate_version "$VERSION"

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
    LATEST_URL="$(curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
    EXPECTED_PREFIX="https://github.com/${REPO}/releases/tag/"
    case "$LATEST_URL" in
        "${EXPECTED_PREFIX}"*)
            TAG="${LATEST_URL#"$EXPECTED_PREFIX"}"
            TAG="${TAG%%\?*}"
            TAG="${TAG%%\#*}"
            ;;
        *)
            err "unexpected latest release redirect URL: ${LATEST_URL}"
            ;;
    esac
    validate_version "$TAG"
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
else
    case "$VERSION" in
        v*) TAG="$VERSION" ;;
        *) TAG="v${VERSION}" ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
fi

TARBALL="rusty-vpnclient-${TARGET}.tar.gz"
if [ "$(id -u)" -eq 0 ]; then
    TMPDIR="$(mktemp -d /tmp/rusty-vpnclient-install.XXXXXX)"
else
    TMPDIR="$(mktemp -d)"
fi
trap 'rm -rf "$TMPDIR"' EXIT INT TERM HUP
chmod 0700 "$TMPDIR"

log "Downloading ${TARBALL} (${TAG}) from ${REPO}..."
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "${BASE_URL}/${TARBALL}" -o "${TMPDIR}/${TARBALL}"
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMPDIR}/SHA256SUMS.txt"

verify_sha256 "${TMPDIR}/SHA256SUMS.txt" "$TARBALL" "${TMPDIR}/${TARBALL}"
verify_provenance "${TMPDIR}/${TARBALL}" "$TAG"
check_archive_safe "${TMPDIR}/${TARBALL}"

EXTRACT_DIR="${TMPDIR}/extract"
mkdir -p "$EXTRACT_DIR"
chmod 0700 "$EXTRACT_DIR"
tar -xzf "${TMPDIR}/${TARBALL}" --no-same-owner --no-same-permissions -C "$EXTRACT_DIR"

if [ -n "$(find "$EXTRACT_DIR" -type l)" ]; then
    err "extracted archive contained unexpected symbolic link(s)"
fi

BIN="${EXTRACT_DIR}/rusty-vpnclient"
if [ ! -f "$BIN" ] || [ -L "$BIN" ]; then
    err "extracted archive did not contain expected regular 'rusty-vpnclient' binary"
fi

if [ "$BIN_ONLY" = "1" ]; then
    mkdir -p "$INSTALL_DIR"
    STAGE_BIN="$(mktemp "${INSTALL_DIR}/.rusty-vpnclient.tmp.XXXXXX")"
    trap 'rm -f "$STAGE_BIN"; rm -rf "$TMPDIR"' EXIT INT TERM HUP
    cp "$BIN" "$STAGE_BIN"
    chmod 0755 "$STAGE_BIN"
    mv -f "$STAGE_BIN" "${INSTALL_DIR}/rusty-vpnclient"
    trap 'rm -rf "$TMPDIR"' EXIT INT TERM HUP
    log "Installed binary only to ${INSTALL_DIR}/rusty-vpnclient"
    log "To finish setting up daemon + UI + tray later, run: sudo ${INSTALL_DIR}/rusty-vpnclient install"
    exit 0
fi

TARGET_BIN="/usr/local/bin/rusty-vpnclient"
if [ "$(id -u)" -eq 0 ]; then
    mkdir -p /usr/local/bin
    STAGE_BIN="$(mktemp /usr/local/bin/.rusty-vpnclient.tmp.XXXXXX)"
    trap 'rm -f "$STAGE_BIN"; rm -rf "$TMPDIR"' EXIT INT TERM HUP
    cp "$BIN" "$STAGE_BIN"
    chmod 0755 "$STAGE_BIN"
    mv -f "$STAGE_BIN" "$TARGET_BIN"
    trap 'rm -rf "$TMPDIR"' EXIT INT TERM HUP
    if [ -n "${SUDO_USER:-}" ]; then
        "$TARGET_BIN" install --binary "$TARGET_BIN" --no-copy-binary --user "$SUDO_USER"
    else
        "$TARGET_BIN" install --binary "$TARGET_BIN" --no-copy-binary
    fi
else
    need_cmd sudo
    TARGET_UID="$(id -u)"
    log "Running unified installer with sudo (installs /usr/local/bin/rusty-vpnclient, daemon, UI launcher, and GNOME top-bar tray)..."
    # Stage binary atomically into /usr/local/bin before executing (avoids failing on noexec $TMPDIR).
    if [ -r /dev/tty ]; then
        # Intentionally attach /dev/tty to sudo's own stdin so `curl ... | sh` can prompt for a password.
        # shellcheck disable=SC2024
        sudo /bin/sh -c 'set -eu; mkdir -p /usr/local/bin; tmp="$(mktemp /usr/local/bin/.rusty-vpnclient.tmp.XXXXXX)"; trap '\''rm -f "$tmp"'\'' EXIT INT TERM HUP; cp "$1" "$tmp"; chmod 0755 "$tmp"; mv -f "$tmp" /usr/local/bin/rusty-vpnclient; trap - EXIT INT TERM HUP; exec /usr/local/bin/rusty-vpnclient install --binary /usr/local/bin/rusty-vpnclient --no-copy-binary --user "$2"' _ "$BIN" "$TARGET_UID" </dev/tty
    else
        sudo /bin/sh -c 'set -eu; mkdir -p /usr/local/bin; tmp="$(mktemp /usr/local/bin/.rusty-vpnclient.tmp.XXXXXX)"; trap '\''rm -f "$tmp"'\'' EXIT INT TERM HUP; cp "$1" "$tmp"; chmod 0755 "$tmp"; mv -f "$tmp" /usr/local/bin/rusty-vpnclient; trap - EXIT INT TERM HUP; exec /usr/local/bin/rusty-vpnclient install --binary /usr/local/bin/rusty-vpnclient --no-copy-binary --user "$2"' _ "$BIN" "$TARGET_UID"
    fi
fi

log "Installation complete! Launch 'rusty-vpnclient ui' or click the Rusty VPNClient icon in your GNOME top bar."
