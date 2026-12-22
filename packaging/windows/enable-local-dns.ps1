param(
    [Parameter(Mandatory=$true)][string]$InterfaceAlias,
    [string]$BackupPath = "$PSScriptRoot\dns-backup.json",
    [string]$LocalDns = "127.0.0.1"
)
$ErrorActionPreference = "Stop"
$adapter = Get-NetAdapter -Name $InterfaceAlias -ErrorAction Stop
if ($adapter.Status -ne "Up") {
    throw "Interface '$InterfaceAlias' is not Up. Refusing to change DNS."
}
$backup = [ordered]@{
    InterfaceAlias = $InterfaceAlias
    InterfaceIndex = $adapter.ifIndex
    IPv4 = (Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4).ServerAddresses
    IPv6 = (Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv6).ServerAddresses
    SavedAt = (Get-Date).ToString("o")
}
$backup | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 $BackupPath
Write-Host "Saved original DNS settings to $BackupPath"
Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses @($LocalDns)
Write-Host "DNS set to $LocalDns. Keep Obscura Local running."
Write-Warning "This script does not install firewall leak protection. Restore the backup if the local proxy is unavailable."
