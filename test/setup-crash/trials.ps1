# Opens each setup many times on this throwaway PC and counts how often it crashes.
# Only for test machines: it installs and removes NexaPass and changes crash settings.
param([int]$Rounds = 12, [int]$Silent = 3)
$ErrorActionPreference = 'Stop'
$names = 'published', 'oneline', 'fixed' | Where-Object { Test-Path "C:\t\$_.exe" }
$os = Get-CimInstance Win32_OperatingSystem
"PC: $($os.Caption) $($os.Version) $env:PROCESSOR_ARCHITECTURE"
function Installed { @(Get-ChildItem HKCU:\Software -ErrorAction Ignore | Where-Object { "$($_.GetValue('InstallLocation'))" -like '*NexaPass*' }).Count }
if (Installed) { throw 'NexaPass is already installed here' }

function Open-Setup($name) {
  $p = Start-Process "C:\t\$name.exe" -PassThru; $null = $p.Handle
  for ($i = 0; $i -lt 300; $i++) {
    if ($p.HasExited) { return '0x{0:X8}' -f $p.ExitCode }
    $p.Refresh(); if ($p.MainWindowTitle) { Stop-Process $p -Force; $p.WaitForExit(); return 'window' }
    Start-Sleep -Milliseconds 100
  }
  Stop-Process $p -Force; 'nothing in 30 s'
}
function Install-Silently($name) {
  $p = Start-Process "C:\t\$name.exe" '/S /currentuser' -PassThru; $null = $p.Handle
  if (-not $p.WaitForExit(120000)) { Stop-Process $p -Force; return 'hung' }
  if ($p.ExitCode) { return '0x{0:X8}' -f $p.ExitCode }
  $dir = "$env:LOCALAPPDATA\Programs\NexaPass"
  $ok = (Installed) -eq 1 -and (Test-Path "$dir\NexaPass.exe")
  Start-Process "$dir\Uninstall NexaPass.exe" "/S _?=$dir" -Wait
  if (Installed) { throw 'the uninstall left its registry key' }
  Remove-Item $dir -Recurse -Force -ErrorAction Ignore
  if ($ok) { 'installed' } else { 'exit 0 but not installed' }
}
$seen = $false
foreach ($r in 1..$Rounds) { foreach ($n in $names) {
  $was = Open-Setup $n; "TRIAL`topen`t$n`t$was"
  if (-not $seen -and $was -like '0xC*') {
    $seen = $true; Start-Sleep 3
    "After the crash, windows on the screen: " + ((Get-Process | Where-Object MainWindowTitle | ForEach-Object { "$($_.Name): $($_.MainWindowTitle)" }) -join '; ')
  }
} }
foreach ($r in 1..$Silent) { foreach ($n in $names) { "TRIAL`tsilent`t$n`t$(Install-Silently $n)" } }
