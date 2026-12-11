#!/usr/bin/env bash
# Aegis Safe Uninstaller for Fedora Workstation
#
# Safety guarantees:
#   - Cleanly stops & disables Aegis systemd units and removes installed binaries,
#     units, Polkit policy, SVG icon, and desktop launcher.
#   - Preserves `/etc/aegis` and `/var/lib/aegis` unless `--purge` is explicitly passed.
#   - Supports `--dry-run` to preview every action without modifying the host.

set -euo pipefail

DRY_RUN=0
PURGE=0

usage() {
    cat <<'EOF'
Usage: sudo ./scripts/uninstall.sh [OPTIONS]

Options:
  --dry-run    Print every uninstall action without modifying the host
  --purge      Also remove /etc/aegis and /var/lib/aegis (config, SQLite DB, quarantine, feeds)
  -h, --help   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --purge)
            PURGE=1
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

echo "=== Aegis Fedora Uninstaller (dry_run=${DRY_RUN}, purge=${PURGE}) ==="

if [[ "${DRY_RUN}" -eq 0 && "${EUID}" -ne 0 ]]; then
    echo "Error: please run as root (e.g. 'sudo ./scripts/uninstall.sh'), or pass --dry-run to preview." >&2
    exit 1
fi

UNITS=(
    aegisd.service
    aegis-scand.service
    aegis-netd.service
    aegis-dnsd.service
    aegis-update.timer
    aegis-update.service
    aegis-update-validate.service
    aegis-update-apply.service
)

echo "[1/4] Stopping and disabling Aegis systemd units..."
if command -v systemctl >/dev/null 2>&1; then
    for unit in "${UNITS[@]}"; do
        run_cmd systemctl disable --now "${unit}" || true
    done
fi

echo "[2/4] Removing installed binaries, units, Polkit policy, icon, and desktop entry..."
run_cmd rm -f \
    /usr/local/sbin/aegisd \
    /usr/local/sbin/aegis-scand \
    /usr/local/sbin/aegis-netd \
    /usr/local/sbin/aegis-dnsd \
    /usr/local/sbin/aegis-update \
    /usr/local/bin/aegisctl \
    /usr/local/bin/aegis-ui \
    /usr/local/bin/aegis-notify \
    /usr/share/polkit-1/actions/org.aegis.policy \
    /usr/share/icons/hicolor/scalable/apps/aegis.svg \
    /usr/share/applications/aegis-ui.desktop

run_cmd rm -rf /usr/local/bin/aegis_ui /usr/local/bin/aegis_notify

for unit in "${UNITS[@]}"; do
    run_cmd rm -f "/etc/systemd/system/${unit}"
done

echo "[3/4] Reloading systemd and desktop caches..."
if command -v systemctl >/dev/null 2>&1; then
    run_cmd systemctl daemon-reload
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    run_cmd update-desktop-database /usr/share/applications
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    run_cmd gtk-update-icon-cache -f -t /usr/share/icons/hicolor
fi

echo "[4/4] Handling configuration and state directories..."
if [[ "${PURGE}" -eq 1 ]]; then
    run_cmd rm -rf /etc/aegis /var/lib/aegis
    echo "      Purged /etc/aegis and /var/lib/aegis (--purge)."
else
    echo "      Preserved /etc/aegis and /var/lib/aegis (re-run with --purge to remove them)."
fi

cat <<'EOF'

=== Aegis Uninstall Complete ===

If you enabled the user-session notification agent, remove it as your normal user:
  systemctl --user disable --now aegis-notify.service
  rm -f ~/.config/systemd/user/aegis-notify.service
  systemctl --user daemon-reload
EOF
