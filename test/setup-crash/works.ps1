# Does the fixed setup do everything the published one did? Only for throwaway test PCs.
$ErrorActionPreference = 'Stop'
Add-Type 'using System; using System.Runtime.InteropServices; public class W {
  [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr w, int id);
  [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr w);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr w, int m, IntPtr a, IntPtr b); }'
function Entries { @(Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction Ignore | Where-Object DisplayName -like 'NexaPass*') }
function Run($name, $options) {
  foreach ($i in 1..15) { $p = Start-Process "C:\t\$name.exe" $options -PassThru; $null = $p.Handle; $p.WaitForExit(); if ($p.ExitCode -ge 0) { break } }
  "$name $options -> exit $($p.ExitCode) on try $i"
}
$dirs = @{ me = "$env:LOCALAPPDATA\Programs\NexaPass"; all = "$env:ProgramFiles\NexaPass" }
function Check($where, $version) {
  $e = @(Entries)
  if ($e.Count -ne 1) { throw "there are $($e.Count) entries in Installed apps" }
  if ($e[0].DisplayVersion -ne $version) { throw "it is $($e[0].DisplayVersion)" }
  $exe = "$($dirs[$where])\NexaPass.exe"
  $v = (Get-Item $exe).VersionInfo.ProductVersion; if ($v -notlike "$version*") { throw "the file is $v" }
  "  Installed apps shows '$($e[0].DisplayName)' $version, file $v"
}
function Open-App($exe) {
  $p = Start-Process $exe -PassThru
  for ($i = 0; $i -lt 60; $i++) { Start-Sleep 1; $w = Get-Process | Where-Object { $_.Name -like 'NexaPass*' -and $_.MainWindowTitle }; if ($w) { break } }
  if (-not $w -or -not $w[0].Responding) { throw 'the app did not open' }
  "  opens: '$($w[0].MainWindowTitle)'"
}
function Close-App { Get-Process NexaPass* -ErrorAction Ignore | Stop-Process -Force; Start-Sleep 2 }
function Uninstall($where) {
  $dir = $dirs[$where]; Start-Process "$dir\Uninstall NexaPass.exe" "/S _?=$dir" -Wait
  if (@(Entries).Count) { throw 'still in Installed apps' }
  if (Test-Path "$dir\NexaPass.exe") { throw 'the app is still there' }
  Remove-Item $dir -Recurse -Force -ErrorAction Ignore; '  uninstalled'
}
if (@(Entries).Count) { throw 'NexaPass is already here' }

'1. Silent install for me'
Run fixed '/S /currentuser'; Check me 1.5.2; Open-App "$($dirs.me)\NexaPass.exe"; Close-App; Uninstall me
'2. Over the published 1.5.1, for me, keeping the data folder'
Run published '/S /currentuser'; Check me 1.5.1; Open-App "$($dirs.me)\NexaPass.exe"; Close-App
$mark = "$env:APPDATA\NexaPass\marker.txt"; if (-not (Test-Path (Split-Path $mark))) { throw 'no data folder' }; 'kept' | Set-Content $mark
Run fixed '/S /currentuser'; Check me 1.5.2; if ((Get-Content $mark) -ne 'kept') { throw 'data changed' }; '  data folder kept'
Open-App "$($dirs.me)\NexaPass.exe"
'3. Again while the app is open'
Run fixed '/S /currentuser'; Check me 1.5.2; Open-App "$($dirs.me)\NexaPass.exe"; Close-App
"  left running: $(@(Get-Process NexaPass* -ErrorAction Ignore).Count)"; Uninstall me
'4. For everyone, over the published 1.5.1'
Run published '/S /allusers'; Check all 1.5.1; Run fixed '/S /allusers'; Check all 1.5.2; Open-App "$($dirs.all)\NexaPass.exe"; Close-App; Uninstall all
'5. By hand, pressing Next, Install and Finish'
$p = Start-Process C:\t\fixed.exe -PassThru; $null = $p.Handle; $pressed = 0
for ($i = 0; $i -lt 240 -and -not $p.HasExited; $i++) {
  Start-Sleep -Milliseconds 500; $p.Refresh(); if ($p.HasExited -or -not $p.MainWindowTitle) { continue }
  $b = [W]::GetDlgItem($p.MainWindowHandle, 1)
  if ($b -ne 0 -and [W]::IsWindowEnabled($b)) { $null = [W]::PostMessage($b, 0xF5, 0, 0); $pressed++ }
}
if (-not $p.HasExited) { throw "the setup is still open: $($p.MainWindowTitle)" }
"  exit $($p.ExitCode) after $pressed presses"; Check me 1.5.2
for ($i = 0; $i -lt 30 -and -not ($w = Get-Process NexaPass* | Where-Object MainWindowTitle); $i++) { Start-Sleep 1 }
"  the app opened at the end: $([bool]$w)"; Close-App; Uninstall me
'6. The portable version'
Open-App C:\t\portable.exe; Close-App
'ALL PASSED'
