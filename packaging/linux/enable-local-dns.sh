#!/usr/bin/env bash
set -euo pipefail

CONNECTION="${1:-}"
BACKUP="${2:-$HOME/.config/obscura-local/nm-dns-backup.txt}"
LOCAL_DNS="${3:-127.0.0.1}"

if [[ -z "$CONNECTION" ]]; then
  echo "Usage: $0 <NetworkManager-connection-name> [backup-file] [local-dns]" >&2
  exit 2
fi
command -v nmcli >/dev/null || { echo "nmcli is required" >&2; exit 1; }
mkdir -p "$(dirname "$BACKUP")"
if [[ -e "$BACKUP" ]]; then
  echo "Backup already exists: $BACKUP (restore or move it first)" >&2
  exit 1
fi

getv() { nmcli -g "$1" connection show "$CONNECTION"; }
{
  printf 'connection=%s\n' "$CONNECTION"
  printf 'ipv4.method=%s\n' "$(getv ipv4.method)"
  printf 'ipv4.dns=%s\n' "$(getv ipv4.dns)"
  printf 'ipv4.ignore-auto-dns=%s\n' "$(getv ipv4.ignore-auto-dns)"
  printf 'ipv6.method=%s\n' "$(getv ipv6.method)"
  printf 'ipv6.dns=%s\n' "$(getv ipv6.dns)"
  printf 'ipv6.ignore-auto-dns=%s\n' "$(getv ipv6.ignore-auto-dns)"
} > "$BACKUP"

nmcli connection modify "$CONNECTION" ipv4.dns "$LOCAL_DNS" ipv4.ignore-auto-dns yes
# Do not alter IPv6 policy automatically; disclose that it may remain a DNS path.
nmcli connection up "$CONNECTION"
echo "Saved original DNS properties to $BACKUP"
echo "IPv4 DNS now points to $LOCAL_DNS. IPv6 DNS was not changed."
echo "This does not add firewall leak protection."
