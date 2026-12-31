# Page heap puts every piece of memory at the end of a page, so reading past the end
# always crashes instead of now and then. Then a debugger says where it crashed.
param([int]$Rounds = 5)
$ErrorActionPreference = 'Stop'
$names = 'published', 'oneline', 'fixed' | Where-Object { Test-Path "C:\t\$_.exe" }
$dumps = 'C:\dumps'; New-Item -ItemType Directory $dumps -Force | Out-Null
$ld = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps'
New-Item $ld -Force | Out-Null
Set-ItemProperty $ld DumpFolder $dumps; Set-ItemProperty $ld DumpType 2 -Type DWord; Set-ItemProperty $ld DumpCount 100 -Type DWord
function Try-All($label, $rounds) {
  foreach ($r in 1..$rounds) { foreach ($n in $names) {
    $p = Start-Process "C:\t\$n.exe" -PassThru; $null = $p.Handle; $was = 'nothing in 40 s'
    for ($i = 0; $i -lt 400; $i++) {
      if ($p.HasExited) { $was = '0x{0:X8}' -f $p.ExitCode; break }
      $p.Refresh(); if ($p.MainWindowTitle) { $was = 'window'; break }
      Start-Sleep -Milliseconds 100
    }
    if (-not $p.HasExited) { Stop-Process $p -Force }
    "TRIAL`t$label`t$n`t$was"
  } }
}
Try-All 'open with dumps' 6
Get-ChildItem $dumps | ForEach-Object { Move-Item $_.FullName ($_.FullName -replace '\\([^\\]+)$', '\plain-$1') }
foreach ($n in $names) {
  $k = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$n.exe"
  New-Item $k -Force | Out-Null
  Set-ItemProperty $k GlobalFlag 0x02000000 -Type DWord; Set-ItemProperty $k PageHeapFlags 3 -Type DWord
}
Try-All 'open with page heap' $Rounds
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Application Error' } -MaxEvents 6 -ErrorAction Ignore | ForEach-Object { $_.Message; '---' }
$cdb = 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x86\cdb.exe'
"cdb: $(Test-Path $cdb)"
$sym = 'srv*C:\sym*https://msdl.microsoft.com/download/symbols'
$pick = @(Get-ChildItem $dumps -Filter 'plain-*published*' | Select-Object -First 2) + @(Get-ChildItem $dumps -Filter 'published*' | Select-Object -First 1) + @(Get-ChildItem $dumps | Where-Object Name -match 'oneline|fixed' | Select-Object -First 2)
foreach ($d in $pick) {
  "##### $($d.Name)"
  & $cdb -z $d.FullName -y $sym -c '.ecxr; r; u @eip L3; ub @eip L6; kb 12; !address @esi; !address @edi; !heap -x @esi; lmvm System; du /c 60 @esi-0x200 L100; q' 2>&1 | Select-Object -Skip 12 | Select-Object -First 160
}
exit 0
