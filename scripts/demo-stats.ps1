# Shows how far demonstration visitors got, per UTC day, from the two small files the live
# services keep beside their stores. Numbers only. Run from the repository root:
#   pwsh -File scripts/demo-stats.ps1
$root = Split-Path -Parent $PSScriptRoot
$files = @{ issuer = Join-Path $root ".state/public/demo-stats.json"; verifier = Join-Path $root ".state/public-verifier/demo-stats.json" }
$days = @{}
foreach ($name in $files.Keys) {
  if (-not (Test-Path $files[$name])) { Write-Host "No file yet from the $name service ($($files[$name]))."; continue }
  $data = Get-Content $files[$name] -Raw | ConvertFrom-Json
  Write-Host "$name counts written $($data.written)"
  foreach ($day in $data.days.PSObject.Properties) {
    if (-not $days.ContainsKey($day.Name)) { $days[$day.Name] = @{} }
    foreach ($field in $day.Value.PSObject.Properties) { $days[$day.Name][$field.Name] = $field.Value }
  }
}
$steps = "viewHome", "viewTry", "viewAgentNote", "viewFromLinkedIn", "agentMessages", "started", "claimed", "enrolled", "issued", "unlockRequested", "walletApproved", "unlocked"
$refusals = "refusedNetworkLimit", "refusedDailyAllowance", "refusedTotalAllowance", "busyRefusals", "refusedClosed", "ticketRejected", "refusedRealAccount", "refusedKnownKey", "wrongCode", "abandonedRemoved"
$days.Keys | Sort-Object | ForEach-Object {
  $row = [ordered]@{ "day (UTC)" = $_ }
  foreach ($k in $steps + $refusals) { $row[$k] = if ($days[$_].ContainsKey($k)) { $days[$_][$k] } else { 0 } }
  [pscustomobject]$row
} | Format-List
Write-Host "Steps: started = pressed the button; claimed = a phone opened the wallet; enrolled = wallet made its key; issued = token saved;"
Write-Host "       unlockRequested = QR shown on the unlock page; walletApproved = phone approved; unlocked = code typed, page opened."
Write-Host "Throttles: refusedNetworkLimit (20 an hour per network), refusedDailyAllowance / refusedTotalAllowance (your signed policy), busyRefusals (general limiter)."
