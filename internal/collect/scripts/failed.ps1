# Prints the services that should be running but are not, one per line.
# Shared by the collector and the post-patch settle check. Skips services
# that stopped cleanly (exit code 0) and trigger-start services, which
# Windows starts on demand and stops again when idle.
Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running' AND ExitCode<>0" |
  Where-Object { -not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)\TriggerInfo") } |
  ForEach-Object { $_.Name }
