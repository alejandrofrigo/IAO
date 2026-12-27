[CmdletBinding()]
param()
$ErrorActionPreference = "Stop"
$Repository = "alejandrofrigo/IAO"
$InstallRoot = Join-Path $env:LOCALAPPDATA "IAOGPT\peer"
$StateRoot = Join-Path $env:LOCALAPPDATA "IAOGPT\peer-state"
$TaskName = "IAOGPT-Independent-Peer"
$BinaryName = "iaogpt-edge-node-windows-x86_64.exe"
$ChecksumName = "$BinaryName.sha256"

Write-Host "IAOGPT Windows independent peer bootstrap"
Write-Host "This installs only on this computer; it does not enroll or control other devices."
$answer = Read-Host "Authorize this computer to run an IAOGPT network peer at logon? (yes/no)"
if ($answer -notin @("yes", "YES", "Yes", "y", "Y")) {
    Write-Host "LOCAL_NETWORK_CONSENT_NOT_GRANTED"
    return
}
$release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repository/releases/latest" -Headers @{ "Accept" = "application/vnd.github+json" }
$binaryAsset = $release.assets | Where-Object { $_.name -eq $BinaryName } | Select-Object -First 1
$checksumAsset = $release.assets | Where-Object { $_.name -eq $ChecksumName } | Select-Object -First 1
if ($null -eq $binaryAsset -or $null -eq $checksumAsset) { throw "WINDOWS_RELEASE_ASSET_MISSING" }
New-Item -ItemType Directory -Force -Path $InstallRoot, $StateRoot | Out-Null
$binaryPath = Join-Path $InstallRoot $BinaryName
$checksumPath = Join-Path $env:TEMP $ChecksumName
Invoke-WebRequest -Uri $binaryAsset.browser_download_url -OutFile $binaryPath
Invoke-WebRequest -Uri $checksumAsset.browser_download_url -OutFile $checksumPath
$checksumText = Get-Content -Raw $checksumPath
if ($checksumText -notmatch '^\s*([a-fA-F0-9]{64})\s+') { throw "RELEASE_CHECKSUM_FORMAT_INVALID" }
$expected = $Matches[1].ToLowerInvariant()
$actual = (Get-FileHash -Algorithm SHA256 -Path $binaryPath).Hash.ToLowerInvariant()
if ($actual -ne $expected) {
    Remove-Item -Force $binaryPath
    throw "PEER_BINARY_SHA256_MISMATCH"
}
$launcher = Join-Path $InstallRoot "run-peer.cmd"
$launcherContent = @"
@echo off
set IAO_STATE_DIR=$StateRoot
set IAO_EDGE_NETWORK_CONSENT=true
set IAO_EDGE_STORAGE_CONSENT=false
set PORT=18080
set IAO_HEALTH_BIND=127.0.0.1
"$binaryPath"
"@
Set-Content -Path $launcher -Value $launcherContent -Encoding ASCII
$quotedLauncher = '"' + $launcher + '"'
$action = New-ScheduledTaskAction -Execute "$env:ComSpec" -Argument ("/c " + $quotedLauncher)
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 2
    try {
        $health = Invoke-RestMethod -Uri "http://127.0.0.1:18080/health/ready" -TimeoutSec 2
        if ($health.ready -eq $true) { $ready = $true; break }
    } catch { }
}
if (-not $ready) { throw "LOCAL_PEER_NOT_READY: task installed but health endpoint did not become ready" }
Write-Host "LOCAL_PEER_READY=true"
Write-Host "LOCAL_STORAGE_CONSENT=false"
Write-Host "REMOTE_PEER_ADMISSION=NOT_YET_VERIFIED"
Write-Host "PERSISTENT_TASK=$TaskName"
Write-Host "STATE_DIRECTORY=$StateRoot"
Write-Host "NEXT: peer discovery runs locally; remote membership still requires each remote operator's signed consent."
