#!/usr/bin/env bash
# Back up the server configuration to the HDD. Usage: sudo ./backup-config.sh
# The archive contains configuration files and a package list. It also contains secrets
# (the agent's client.keys), so it gets mode 600 and must never be committed to git.
set -euo pipefail

DEST="${DEST:-/mnt/data/backups/config}"
STAMP="$(date +%F_%H%M)"
ARCHIVE="$DEST/server-config-$STAMP.tar.gz"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Paths relative to the filesystem root. Adjust the home directory to your user name.
PATHS=(
  etc/ssh/sshd_config.d
  etc/fail2ban/jail.local
  etc/netplan
  etc/ufw
  etc/audit/rules.d
  etc/fstab
  etc/sysctl.d/99-swappiness.conf
  etc/apt/sources.list.d
  etc/apt/apt.conf.d/20auto-upgrades
  var/ossec/etc/ossec.conf
  var/ossec/etc/client.keys
  home/server/.ssh/authorized_keys
)

# Only existing paths, so that a missing file does not abort the backup
EXISTING=()
for p in "${PATHS[@]}"; do
  if [ -e "/$p" ]; then EXISTING+=("$p"); else echo "skipped (not found): /$p"; fi
done

# Manually installed packages and the current ufw state
apt-mark showmanual > "$TMP/packages-manual.txt"
ufw status verbose > "$TMP/ufw-status.txt" 2>&1 || true

mkdir -p "$DEST"
chmod 700 "$DEST"
tar czf "$ARCHIVE" -C / "${EXISTING[@]}" -C "$TMP" packages-manual.txt ufw-status.txt
chmod 600 "$ARCHIVE"

echo "done: $ARCHIVE"
tar tzf "$ARCHIVE" | head -n 40
