#!/usr/bin/env bash
set -euo pipefail
BACKUP="${1:-$HOME/.config/obscura-local/nm-dns-backup.txt}"
[[ -f "$BACKUP" ]] || { echo "Backup not found: $BACKUP" >&2; exit 1; }

# Parse our own key=value snapshot; do not source it as shell code.
getv() { sed -n "s/^$1=//p" "$BACKUP" | head -n1; }
CONNECTION="$(getv connection)"
[[ -n "$CONNECTION" ]] || { echo "Invalid backup: connection missing" >&2; exit 1; }

for key in ipv4.method ipv4.dns ipv4.ignore-auto-dns ipv6.method ipv6.dns ipv6.ignore-auto-dns; do
  value="$(getv "$key")"
  case "$key" in
    ipv4.dns|ipv6.dns)
      if [[ -z "$value" || "$value" == "--" ]]; then
        nmcli connection modify "$CONNECTION" "$key" ""
      else
        nmcli connection modify "$CONNECTION" "$key" "$value"
      fi
      ;;
    *)
      [[ -n "$value" && "$value" != "--" ]] && nmcli connection modify "$CONNECTION" "$key" "$value"
      ;;
  esac
done
nmcli connection up "$CONNECTION"
echo "Restored NetworkManager DNS properties for '$CONNECTION'."
