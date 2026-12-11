#!/usr/bin/env bash
# Aegis Safe Guided Installer for Fedora Workstation (Stages 1-10)
#
# Safety guarantees:
#   - Strictly keeps `mode = "dry-run"` (never auto-enables `enforce`).
#   - Never overwrites an existing `/etc/aegis/config.toml`.
#   - Supports `--dry-run` (prints every command without modifying the host)
#     and `--skip-build` (uses existing `aegis/target/release/` binaries).

set -euo pipefail

DRY_RUN=0
SKIP_BUILD=0

usage() {
    cat <<'EOF'
Usage: sudo ./scripts/install.sh [OPTIONS]

Options:
  --dry-run      Print every install action without modifying the host
  --skip-build   Skip `cargo build --release` and install existing release binaries
  -h, --help     Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
AEGIS_DIR="${REPO_ROOT}/aegis"
ASSETS_DIR="${REPO_ROOT}/assets"

run_cmd() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run]'
        for arg in "$@"; do
            printf ' %q' "${arg}"
        done
        printf '\n'
    else
        "$@"
    fi
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Error: required command '$1' not found in PATH." >&2
        exit 1
    fi
}

echo "=== Aegis Fedora Installer (dry_run=${DRY_RUN}, skip_build=${SKIP_BUILD}) ==="

if [[ "${DRY_RUN}" -eq 0 && "${EUID}" -ne 0 ]]; then
    echo "Error: please run as root (e.g. 'sudo ./scripts/install.sh'), or pass --dry-run to preview." >&2
    exit 1
fi

require_cmd systemctl
if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    require_cmd cargo
fi

# 1. Build release binaries (unless --skip-build)
DAEMON_BINS=(aegisd aegis-scand aegis-netd aegis-dnsd aegis-update)
RELEASE_DIR="${AEGIS_DIR}/target/release"

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    echo "[1/7] Building Rust release workspace..."
    if [[ "${DRY_RUN}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
        run_cmd sudo -u "${SUDO_USER}" cargo build --release --manifest-path "${AEGIS_DIR}/Cargo.toml"
    else
        run_cmd cargo build --release --manifest-path "${AEGIS_DIR}/Cargo.toml"
    fi
else
    echo "[1/7] Skipping build (--skip-build); expecting binaries in ${RELEASE_DIR}"
    if [[ "${DRY_RUN}" -eq 0 ]]; then
        for bin in "${DAEMON_BINS[@]}"; do
            if [[ ! -x "${RELEASE_DIR}/${bin}" ]]; then
                echo "Error: missing release binary '${RELEASE_DIR}/${bin}'. Run without --skip-build first." >&2
                exit 1
            fi
        done
    fi
fi

# 2. Idempotently create system groups & unprivileged service accounts
echo "[2/7] Ensuring system group 'aegis' and service accounts..."
if ! getent group aegis >/dev/null 2>&1; then
    run_cmd groupadd --system aegis
fi
if ! id -u aegis-scand >/dev/null 2>&1; then
    run_cmd useradd --system --no-create-home --shell /usr/sbin/nologin --gid aegis aegis-scand
fi
if getent group virusgroup >/dev/null 2>&1; then
    if ! id -nG aegis-scand 2>/dev/null | grep -qw virusgroup; then
        run_cmd usermod -aG virusgroup aegis-scand
    fi
fi
if ! id -u aegis-update >/dev/null 2>&1; then
    run_cmd useradd --system --no-create-home --shell /usr/sbin/nologin --gid aegis aegis-update
fi
if ! id -u aegis-dnsd >/dev/null 2>&1; then
    run_cmd useradd --system --no-create-home --shell /usr/sbin/nologin --groups aegis aegis-dnsd
fi
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    if ! id -nG "${SUDO_USER}" 2>/dev/null | grep -qw aegis; then
        run_cmd usermod -aG aegis "${SUDO_USER}"
    fi
fi

# 3. Create configuration and state directories
echo "[3/7] Ensuring /etc/aegis and /var/lib/aegis directories..."
run_cmd install -d -m 0750 -o root -g aegis /etc/aegis /etc/aegis/rules.d
run_cmd install -d -m 0755 -o root -g aegis /var/lib/aegis /var/lib/aegis/feeds
run_cmd install -d -m 1775 -o root -g aegis /var/lib/aegis/staging
run_cmd install -d -m 0750 -o aegis-update -g aegis /var/lib/aegis/staging/incoming
run_cmd install -d -m 0750 -o aegis-scand -g aegis /var/lib/aegis/staging/verified

HOME_FS_TYPE="$(stat -f -c %T /home 2>/dev/null || true)"
SNAPSHOT_DIR="/home/.aegis-snapshots"
if [[ "${HOME_FS_TYPE}" == "btrfs" && ! -e "${SNAPSHOT_DIR}" ]]; then
    # Plain root-owned directory (NOT `btrfs subvolume create`) so st_dev matches /home.
    run_cmd install -d -m 0700 -o root -g root "${SNAPSHOT_DIR}"
fi

# 4. Install daemons -> /usr/local/sbin and CLI/UI/notify -> /usr/local/bin
echo "[4/7] Installing daemons to /usr/local/sbin and CLI/UI/notify to /usr/local/bin..."
run_cmd install -d -m 0755 /usr/local/sbin /usr/local/bin
for bin in "${DAEMON_BINS[@]}"; do
    run_cmd install -m 0755 "${RELEASE_DIR}/${bin}" "/usr/local/sbin/${bin}"
done

run_cmd install -m 0755 "${AEGIS_DIR}/cli/aegisctl" /usr/local/bin/aegisctl
run_cmd install -m 0755 "${AEGIS_DIR}/ui/aegis-ui" /usr/local/bin/aegis-ui
run_cmd rm -rf /usr/local/bin/aegis_ui
run_cmd cp -r "${AEGIS_DIR}/ui/aegis_ui" /usr/local/bin/aegis_ui
run_cmd install -m 0755 "${AEGIS_DIR}/notify/aegis-notify" /usr/local/bin/aegis-notify
run_cmd rm -rf /usr/local/bin/aegis_notify
run_cmd cp -r "${AEGIS_DIR}/notify/aegis_notify" /usr/local/bin/aegis_notify
run_cmd find /usr/local/bin/aegis_ui /usr/local/bin/aegis_notify -type d -name __pycache__ -exec rm -rf {} +
run_cmd chown -R root:root /usr/local/bin/aegis_ui /usr/local/bin/aegis_notify
run_cmd chmod -R u=rwX,go=rX /usr/local/bin/aegis_ui /usr/local/bin/aegis_notify

# 5. Install systemd units, Polkit policy, SVG icon, and KDE/Freedesktop launcher
echo "[5/7] Installing systemd units, Polkit policy, SVG logo, and desktop launcher..."
UNIT_FILES=(
    aegisd.service
    aegis-scand.service
    aegis-netd.service
    aegis-dnsd.service
    aegis-update.service
    aegis-update-validate.service
    aegis-update-apply.service
    aegis-update.timer
)
for unit in "${UNIT_FILES[@]}"; do
    run_cmd install -m 0644 "${AEGIS_DIR}/systemd/${unit}" "/etc/systemd/system/${unit}"
done

run_cmd install -d -m 0755 /usr/share/polkit-1/actions
run_cmd install -m 0644 "${AEGIS_DIR}/config/org.aegis.policy" /usr/share/polkit-1/actions/org.aegis.policy

run_cmd install -d -m 0755 /usr/share/icons/hicolor/scalable/apps /usr/share/applications
run_cmd install -m 0644 "${ASSETS_DIR}/aegis-logo.svg" /usr/share/icons/hicolor/scalable/apps/aegis.svg
run_cmd install -m 0644 "${ASSETS_DIR}/aegis-ui.desktop" /usr/share/applications/aegis-ui.desktop
if command -v update-desktop-database >/dev/null 2>&1; then
    run_cmd update-desktop-database /usr/share/applications
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    run_cmd gtk-update-icon-cache -f -t /usr/share/icons/hicolor
fi

# 6. Install default config ONLY if absent (always leaves mode = "dry-run")
echo "[6/7] Installing default configuration (preserving existing /etc/aegis/config.toml)..."
if [[ ! -e /etc/aegis/config.toml ]]; then
    run_cmd install -m 0640 -o root -g aegis "${AEGIS_DIR}/config/config.toml" /etc/aegis/config.toml
else
    echo "      Existing /etc/aegis/config.toml preserved untouched."
fi
if [[ ! -e /etc/aegis/rules.d/00-starter-rules.yaml ]]; then
    run_cmd install -m 0644 -o root -g aegis "${AEGIS_DIR}/config/rules.d/00-starter-rules.yaml" /etc/aegis/rules.d/00-starter-rules.yaml
else
    echo "      Existing /etc/aegis/rules.d/00-starter-rules.yaml preserved untouched."
fi
if [[ ! -e /etc/aegis/freshclam.conf ]]; then
    run_cmd install -m 0644 -o root -g aegis "${AEGIS_DIR}/config/freshclam.conf" /etc/aegis/freshclam.conf
else
    echo "      Existing /etc/aegis/freshclam.conf preserved untouched."
fi
if [[ ! -e /etc/aegis/update-secrets.toml ]]; then
    run_cmd install -m 0600 -o root -g root "${AEGIS_DIR}/config/update-secrets.toml.example" /etc/aegis/update-secrets.toml
else
    echo "      Existing /etc/aegis/update-secrets.toml preserved untouched."
fi

# 7. Restore SELinux contexts (if enforcing/enabled) and enable core services
echo "[7/7] Reloading systemd and enabling core services (dry-run mode)..."
if [[ "${DRY_RUN}" -eq 1 ]] || { command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled && command -v restorecon >/dev/null 2>&1; }; then
    RESTORECON_PATHS=(
        /usr/local/sbin/aegisd
        /usr/local/sbin/aegis-scand
        /usr/local/sbin/aegis-netd
        /usr/local/sbin/aegis-dnsd
        /usr/local/sbin/aegis-update
        /usr/local/bin/aegisctl
        /usr/local/bin/aegis-ui
        /usr/local/bin/aegis_ui
        /usr/local/bin/aegis-notify
        /usr/local/bin/aegis_notify
        /etc/aegis
        /var/lib/aegis
        /usr/share/icons/hicolor/scalable/apps/aegis.svg
        /usr/share/applications/aegis-ui.desktop
    )
    if [[ -e /etc/aegis/freshclam.conf ]] || [[ "${DRY_RUN}" -eq 1 ]]; then
        RESTORECON_PATHS+=(/etc/aegis/freshclam.conf)
    fi
    if [[ -e /etc/aegis/update-secrets.toml ]] || [[ "${DRY_RUN}" -eq 1 ]]; then
        RESTORECON_PATHS+=(/etc/aegis/update-secrets.toml)
    fi
    if [[ -d "${SNAPSHOT_DIR}" ]] || [[ "${DRY_RUN}" -eq 1 && "${HOME_FS_TYPE}" == "btrfs" ]]; then
        RESTORECON_PATHS+=("${SNAPSHOT_DIR}")
    fi
    run_cmd restorecon -Rv "${RESTORECON_PATHS[@]}"
fi

run_cmd systemctl daemon-reload
run_cmd systemctl enable --now aegis-scand.service aegisd.service aegis-update.timer

cat <<'EOF'

=== Aegis Install Complete (mode = "dry-run") ===

Next steps as your normal (non-root) desktop user:
  1. Refresh group membership if newly added to 'aegis':
       newgrp aegis
  2. Enable the KDE Plasma / freedesktop desktop notification agent:
       install -Dm 0644 aegis/notify/aegis-notify.service ~/.config/systemd/user/aegis-notify.service
       systemctl --user daemon-reload && systemctl --user enable --now aegis-notify.service
  3. Run the read-only health & enforce-readiness preflight:
       aegisctl doctor
  4. Launch the desktop dashboard from KDE Application Launcher ("Aegis Dynamic Defence") or:
       aegis-ui

Aegis remains in safe `mode = "dry-run"`. Review `aegis/docs/enforce-checklist.md` before enabling enforce mode.
EOF
