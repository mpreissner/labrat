$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
#@@PACKAGES@@
if ($labratPackages.Count -gt 0) { "labrat: subset $($labratPackages.Count) packages" }
$session = New-Object -ComObject Microsoft.Update.Session
$result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0")
$coll = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $result.Updates) {
  if ($labratPackages.Count -gt 0) {
    $ids = @($u.KBArticleIDs | ForEach-Object { "KB$_" }) + @($u.Identity.UpdateID)
    if (-not ($ids | Where-Object { $labratPackages -contains $_ })) { continue }
  }
  if (-not $u.EulaAccepted) { $u.AcceptEula() }
  [void]$coll.Add($u)
  "queued: $($u.Title)"
}
if ($coll.Count -eq 0) { 'labrat: nothing to install'; exit 0 }
$dl = $session.CreateUpdateDownloader()
$dl.Updates = $coll
$d = $dl.Download()
"download result: $($d.ResultCode)"
$inst = $session.CreateUpdateInstaller()
$inst.Updates = $coll
$r = $inst.Install()
for ($i = 0; $i -lt $coll.Count; $i++) {
  "{0}: {1}" -f $coll.Item($i).Title, $r.GetUpdateResult($i).ResultCode
}
"labrat: install result $($r.ResultCode) reboot=$($r.RebootRequired)"
# ResultCode 2 = succeeded, 3 = succeeded with errors
if ($r.ResultCode -ne 2 -and $r.ResultCode -ne 3) { exit 1 }
