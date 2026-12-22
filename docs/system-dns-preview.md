# System DNS preview (manual, experimental)

This milestone adds opt-in helper scripts. They are **not** wired into the GUI
and are not a system service. They require administrator/root privileges and
must only be used after the local proxy has been tested.

## Before changing system DNS

1. Start Obscura Local and confirm that it listens on `127.0.0.1:5353`.
2. Test both UDP and TCP with `dig`.
3. Stop other DNS proxy tools that may own port 53.
4. Keep a terminal open and know how to restore the saved settings.
5. The helper scripts below use the standard local DNS port `53`. Change the
   proxy bind address in `config/obscura.toml` to `127.0.0.1:53` and restart
   Obscura Local before switching system DNS.

## Windows (PowerShell as Administrator)

List interfaces:

```powershell
Get-NetAdapter
```

Save and switch:

```powershell
.\packaging\windows\enable-local-dns.ps1 -InterfaceAlias "Ethernet"
```

Restore:

```powershell
.\packaging\windows\restore-dns.ps1
```

The backup file is stored next to the script. Keep it until restoration has
been confirmed. The script resets addresses when the original address list was
empty (automatic DNS configuration). Review the generated backup before use.

## Linux (NetworkManager)

List connection names:

```bash
nmcli -t -f NAME,DEVICE connection show --active
```

Switch IPv4 DNS:

```bash
sudo ./packaging/linux/enable-local-dns.sh "Wired connection 1"
```

Restore:

```bash
sudo ./packaging/linux/restore-dns.sh
```

The script leaves IPv6 DNS unchanged. This means IPv6 may continue to use a
different resolver; this preview is not leak-proof. Do not interpret it as a
complete DNS lockdown.

## Important limitations

- These scripts are manual and not integrated with the GUI.
- There is no crash-safe watchdog or automatic rollback.
- Windows helper stores the DNS address lists but requires review for complex
  multi-interface/VPN setups.
- Linux helper targets NetworkManager only; it does not support systemd-networkd
  or all systemd-resolved configurations.
- No firewall rule blocks direct DNS traffic.
- DoH protects the client-to-resolver leg only.
