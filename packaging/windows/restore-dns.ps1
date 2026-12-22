param(
    [string]$BackupPath = "$PSScriptRoot\dns-backup.json"
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path $BackupPath)) { throw "Backup not found: $BackupPath" }
$backup = Get-Content $BackupPath -Raw | ConvertFrom-Json
$adapter = Get-NetAdapter -InterfaceIndex $backup.InterfaceIndex -ErrorAction Stop
if ($null -eq $backup.IPv4 -or @($backup.IPv4).Count -eq 0) {
    # Empty ServerAddresses means DHCP-provided DNS / automatic configuration.
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses
} else {
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ServerAddresses @($backup.IPv4)
}
if ($null -eq $backup.IPv6 -or @($backup.IPv6).Count -eq 0) {
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses
} else {
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6 -ServerAddresses @($backup.IPv6)
}
Write-Host "Restored DNS settings for $($backup.InterfaceAlias)."
