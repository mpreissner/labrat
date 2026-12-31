$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Sec($n) { "@@SECTION $n" }
$os = Get-CimInstance Win32_OperatingSystem
Sec 'os'
"ID=windows"
"NAME=`"$($os.Caption)`""
"VERSION_ID=$($os.Version)"
"PRETTY_NAME=`"$($os.Caption) ($($os.Version))`""
Sec 'family'
'windows'
Sec 'wu'
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and IsHidden=0")
foreach ($u in $result.Updates) {
  $kb = (@($u.KBArticleIDs) | ForEach-Object { "KB$_" }) -join ','
  $cat = (@($u.Categories) | ForEach-Object { $_.Name }) -join ','
  $cves = (@($u.CveIDs) | ForEach-Object { $_ }) -join ','
  $title = ($u.Title -replace "[`t`r`n]", ' ')
  $reboot = 0
  if ($u.InstallationBehavior.RebootBehavior -ne 0) { $reboot = 1 }
  "{0}`t{1}`t{2}`t{3}`t{4}`t{5}`t{6}" -f $u.Identity.UpdateID, $kb, $title, $u.MsrcSeverity, $cat, $cves, $reboot
}
Sec 'reboot'
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { 'yes' }
elseif (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { 'yes' }
Sec 'failed'
Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | ForEach-Object { $_.Name }
Sec 'services'
Get-CimInstance Win32_Service -Filter "State='Running'" | ForEach-Object { $_.Name }
Sec 'end'
