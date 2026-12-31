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

validate_allowed_https_url() {
    _v_url="$1"
    if [ -z "$_v_url" ]; then
        return 1
    fi
    if ! LC_ALL=C printf '%s\n' "$_v_url" | LC_ALL=C awk '
        NR > 1 { exit 1 }
        /[[:space:]\\]/ { exit 1 }
        {
            for (i = 1; i <= length($0); i++) {
                c = substr($0, i, 1)
                if (c < " " || c == "\177") exit 1
            }
        }
    '; then
        return 1
    fi
    case "$_v_url" in
        https://*) _v_rest="${_v_url#https://}" ;;
        *) return 1 ;;
    esac
    _v_auth="${_v_rest%%/*}"
    _v_auth="${_v_auth%%\?*}"
    _v_auth="${_v_auth%%\#*}"
    case "$_v_auth" in
        ""|*@*) return 1 ;;
    esac
    case "$_v_auth" in
        *:*)
            _v_host="${_v_auth%%:*}"
            _v_port="${_v_auth#*:}"
            if [ "$_v_port" != "443" ]; then
                return 1
            fi
            ;;
        *)
            _v_host="$_v_auth"
            ;;
    esac
    _v_host_lc="$(LC_ALL=C printf '%s' "$_v_host" | LC_ALL=C awk '{ print tolower($0) }')"
    case "$_v_host_lc" in
        github.com|api.github.com|objects.githubusercontent.com|release-assets.githubusercontent.com)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

resolve_redirect_url() {
    _r_cur="$1"
    _r_loc="$2"
    if [ -z "$_r_loc" ]; then
        return 1
    fi
    if ! validate_allowed_https_url "$_r_cur"; then
        return 1
    fi
    if ! LC_ALL=C printf '%s\n' "$_r_loc" | LC_ALL=C awk '
        NR > 1 { exit 1 }
        /[[:space:]\\]/ { exit 1 }
        {
            for (i = 1; i <= length($0); i++) {
                c = substr($0, i, 1)
                if (c < " " || c == "\177") exit 1
            }
        }
    '; then
        return 1
    fi
    case "$_r_loc" in
        //*)
            return 1
            ;;
        /*)
            _r_rest="${_r_cur#https://}"
            _r_auth="${_r_rest%%/*}"
            _r_auth="${_r_auth%%\?*}"
            _r_auth="${_r_auth%%\#*}"
            _r_next="https://${_r_auth}${_r_loc}"
            ;;
        https://*)
            _r_next="$_r_loc"
            ;;
        *)
            return 1
            ;;
    esac
    if ! validate_allowed_https_url "$_r_next"; then
        return 1
    fi
    printf '%s\n' "$_r_next"
}

extract_location_header() {
    awk '
        { sub(/\r$/, "", $0) }
        tolower($0) ~ /^location:[[:space:]]*/ {
            sub(/^[^:]*:[[:space:]]*/, "", $0)
            sub(/[[:space:]]+$/, "", $0)
            val = $0
        }
        END { print val }
    ' "$1"
}

download_allowed_https() {
    _d_url="$1"
    _d_out="$2"
    _d_hdr="${_d_out}.headers"
    _d_hop=0
    while :; do
        if ! validate_allowed_https_url "$_d_url"; then
            rm -f "$_d_hdr" "$_d_out"
            err "refusing disallowed download URL: ${_d_url}"
        fi
        : > "$_d_hdr"
        _d_code="$(curl --proto '=https' --tlsv1.2 --max-redirs 0 -fsS -D "$_d_hdr" -o "$_d_out" -w '%{http_code}' "$_d_url")" || {
            rm -f "$_d_hdr" "$_d_out"
            err "failed downloading ${_d_url}"
        }
        case "$_d_code" in
            200|201|204|206)
                rm -f "$_d_hdr"
                return 0
                ;;
            301|302|303|307|308)
                if [ "$_d_hop" -ge 5 ]; then
                    rm -f "$_d_hdr" "$_d_out"
                    err "too many redirects while downloading ${1}"
                fi
                _d_loc="$(extract_location_header "$_d_hdr")"
                rm -f "$_d_hdr" "$_d_out"
                _d_next="$(resolve_redirect_url "$_d_url" "$_d_loc")" || {
                    err "refusing disallowed redirect target from ${_d_url}: ${_d_loc}"
                }
                _d_url="$_d_next"
                _d_hop=$((_d_hop + 1))
                ;;
            *)
                rm -f "$_d_hdr" "$_d_out"
                err "unexpected HTTP status ${_d_code} downloading ${_d_url}"
                ;;
        esac
    done
}

normalize_https_host_port() {
    _n_url="$1"
    _n_rest="${_n_url#https://}"
    _n_auth="${_n_rest%%/*}"
    _n_auth="${_n_auth%%\?*}"
    _n_auth="${_n_auth%%\#*}"
    _n_tail="${_n_rest#"$_n_auth"}"
    case "$_n_auth" in
        *:443) _n_host="${_n_auth%:443}" ;;
        *) _n_host="$_n_auth" ;;
    esac
    _n_host_lc="$(LC_ALL=C printf '%s' "$_n_host" | LC_ALL=C awk '{ print tolower($0) }')"
    printf 'https://%s%s\n' "$_n_host_lc" "$_n_tail"
}

resolve_latest_tag() {
    _t_repo="$1"
    _t_hdr="$2"
    _t_url="https://github.com/${_t_repo}/releases/latest"
    _t_prefix="https://github.com/${_t_repo}/releases/tag/"
    _t_hop=0
    while :; do
        if ! validate_allowed_https_url "$_t_url"; then
            rm -f "$_t_hdr"
            err "refusing disallowed latest-release URL: ${_t_url}"
        fi
        _t_norm="$(normalize_https_host_port "$_t_url")"
        case "$_t_norm" in
            "${_t_prefix}"*)
                _t_tag="${_t_norm#"$_t_prefix"}"
                _t_tag="${_t_tag%%\?*}"
                _t_tag="${_t_tag%%\#*}"
                rm -f "$_t_hdr"
                validate_version "$_t_tag"
                printf '%s\n' "$_t_tag"
                return 0
                ;;
        esac
        : > "$_t_hdr"
        _t_code="$(curl --proto '=https' --tlsv1.2 --max-redirs 0 -fsS -D "$_t_hdr" -o /dev/null -w '%{http_code}' "$_t_url")" || {
            rm -f "$_t_hdr"
            err "failed resolving latest release from ${_t_url}"
        }
        case "$_t_code" in
            301|302|303|307|308)
                if [ "$_t_hop" -ge 5 ]; then
                    rm -f "$_t_hdr"
                    err "too many redirects while resolving latest release for ${_t_repo}"
                fi
                _t_loc="$(extract_location_header "$_t_hdr")"
                rm -f "$_t_hdr"
                _t_next="$(resolve_redirect_url "$_t_url" "$_t_loc")" || {
                    err "unexpected or disallowed latest release redirect from ${_t_url}: ${_t_loc}"
                }
                _t_url="$_t_next"
                _t_hop=$((_t_hop + 1))
                ;;
            *)
                rm -f "$_t_hdr"
                err "unexpected HTTP status ${_t_code} resolving latest release at ${_t_url}"
                ;;
        esac
    done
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

if [ "$(id -u)" -eq 0 ]; then
    TMPDIR="$(mktemp -d /tmp/rusty-vpnclient-install.XXXXXX)"
else
    TMPDIR="$(mktemp -d)"
fi
trap 'rm -rf "$TMPDIR"' EXIT INT TERM HUP
chmod 0700 "$TMPDIR"

if [ "$VERSION" = "latest" ]; then
    TAG="$(resolve_latest_tag "$REPO" "${TMPDIR}/latest.headers")"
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

log "Downloading ${TARBALL} (${TAG}) from ${REPO}..."
download_allowed_https "${BASE_URL}/${TARBALL}" "${TMPDIR}/${TARBALL}"
download_allowed_https "${BASE_URL}/SHA256SUMS.txt" "${TMPDIR}/SHA256SUMS.txt"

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
