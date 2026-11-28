[CmdletBinding()]
param([switch]$PromptForWifiPassword, [Parameter(Mandatory)] [string]$Ssid)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security.Cryptography.ProtectedData
$target = Join-Path $PSScriptRoot 'shell-private\lan-credentials.dpapi'
if (Test-Path -LiteralPath $target) { throw 'Credentials already exist; do not overwrite the active LAN key.' }
if ($PromptForWifiPassword) {
    $secure = Read-Host -Prompt 'Wi-Fi password (hidden)' -AsSecureString
    $password = [System.Net.NetworkCredential]::new('', $secure).Password
} else {
    $lines = & netsh.exe wlan show profile "name=$Ssid" key=clear
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read Wi-Fi profile; rerun with -PromptForWifiPassword.' }
    $line = $lines | Where-Object { $_ -match '^\s*Key Content\s*:' } | Select-Object -First 1
    if (!$line) { throw 'No saved Wi-Fi key available; rerun with -PromptForWifiPassword.' }
    if ($line -notmatch '^\s*Key Content\s*: (.*)$') { throw 'Unexpected profile output; rerun with -PromptForWifiPassword.' }
    $password = $Matches[1]
}
if ([Text.Encoding]::UTF8.GetByteCount($Ssid) -notin (1..31) -or [Text.Encoding]::UTF8.GetByteCount($password) -notin (8..63)) { throw 'Invalid UTF-8 Wi-Fi credential lengths (SSID 1–31 bytes; password 8–63 bytes).' }
$key = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
$raw = [Text.Encoding]::UTF8.GetBytes((@{ssid=$Ssid; password=$password; psk=[Convert]::ToHexString($key); identity='zephyr-shell'} | ConvertTo-Json -Compress))
try {
    $scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
    $cipher = [Security.Cryptography.ProtectedData]::Protect($raw, $null, $scope)
    $f = [IO.File]::Open($target, [IO.FileMode]::CreateNew)
    try { $f.Write($cipher) } finally { $f.Dispose() }
} finally {
    [Array]::Clear($raw)
    [Array]::Clear($key)
    Remove-Variable -Name password,lines,line,secure -ErrorAction SilentlyContinue
}
'Encrypted Wi-Fi SSID/password and independent LAN shell key with Windows DPAPI CurrentUser.'
