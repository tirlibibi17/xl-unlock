# Installs xl-unlock, checks the result and the Path entry, installs it again
# the way an update does, then uninstalls it:   tests\installer.ps1 1.0.0
param([string]$Version)
$ErrorActionPreference = "Stop"
$setup = "dist\XlUnlock-Setup-$Version.exe"

function Install([string]$Options) {
    $p = Start-Process $setup "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART $Options" -PassThru
    $null = $p.Handle   # keeps the exit code readable
    if (-not $p.WaitForExit(120000)) { throw "the installer hangs" }
    if ($p.ExitCode -ne 0) { throw "the installer ended with code $($p.ExitCode)" }
}

function UserPath() {
    [Microsoft.Win32.Registry]::GetValue("HKEY_CURRENT_USER\Environment", "Path", "")
}

Install "/TASKS=addtopath"
$uninstall = "Software\Microsoft\Windows\CurrentVersion\Uninstall"
$entry = Get-ItemProperty "HKCU:\$uninstall\*", "HKLM:\$uninstall\*" -ErrorAction SilentlyContinue |
    Where-Object { $_.PSObject.Properties["DisplayName"] -and $_.DisplayName -eq "xl-unlock" }
if (-not $entry) { throw "not listed in Installed apps" }
if ($entry.DisplayVersion -ne $Version) { throw "wrong version installed: $($entry.DisplayVersion)" }
$exe = Join-Path $entry.InstallLocation "XlUnlock.exe"
if (-not (Test-Path $exe)) { throw "the exe is not at $exe" }
if ((UserPath) -notlike "*$($entry.InstallLocation.TrimEnd('\'))*") { throw "install folder not added to Path" }

# The exe actually runs (windowed: check the exit code, not captured output)
$v = Start-Process $exe "--version" -PassThru
$null = $v.Handle
if (-not $v.WaitForExit(30000)) { $v.Kill(); throw "--version hung" }
if ($v.ExitCode -ne 0) { throw "--version exited $($v.ExitCode)" }

# An update reinstalls over the top, keeping the Path choice
Install ""
if ((UserPath) -notlike "*$($entry.InstallLocation.TrimEnd('\'))*") { throw "Path lost after the update" }

Start-Process (Join-Path $entry.InstallLocation "unins000.exe") "/VERYSILENT /SUPPRESSMSGBOXES" -Wait
Start-Sleep 3
if ((UserPath) -like "*$($entry.InstallLocation.TrimEnd('\'))*") { throw "install folder still in Path after uninstall" }
Write-Host "Installer test passed"
