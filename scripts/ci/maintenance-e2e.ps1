param(
    [Parameter(Mandatory = $true)]
    [string]$Agent
)

$ErrorActionPreference = 'Stop'

$tmp = Join-Path $env:RUNNER_TEMP ("maint-e2e-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try {
    $cfg = Join-Path $tmp 'pm-support.conf'
    $badCfg = Join-Path $tmp 'wg-bad.conf'
    $stateDir = Join-Path $tmp 'state'

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $b1 = New-Object byte[] 32; $rng.GetBytes($b1)
    $b2 = New-Object byte[] 32; $rng.GetBytes($b2)
    $priv = [Convert]::ToBase64String($b1)
    $pub = [Convert]::ToBase64String($b2)

    $validContent = @"
[Interface]
PrivateKey = $priv
Address = 10.251.0.2/24
ListenPort = 51839

[Peer]
PublicKey = $pub
AllowedIPs = 10.251.0.1/32
Endpoint = 127.0.0.1:51839
PersistentKeepalive = 25
"@
    [IO.File]::WriteAllText($cfg, $validContent)
    [IO.File]::WriteAllText($badCfg, ($validContent -replace '10\.251\.0\.1/32', '0.0.0.0/0'))

    & $Agent maintenance preflight --config $badCfg --state-dir $stateDir 2>$null
    if ($LASTEXITCODE -eq 0) {
        throw 'Expected broad-route preflight to fail on Windows'
    }

    $preflightJson = & $Agent maintenance preflight --config $cfg --state-dir $stateDir --json | ConvertFrom-Json
    if ($preflightJson.state -ne 'ok' -or $preflightJson.interface -ne 'pm-support') {
        throw "Unexpected Windows preflight JSON: $($preflightJson | ConvertTo-Json -Compress)"
    }

    # Verify Windows Scheduled Task registration works cleanly with PeerimeterMaintUpdate.
    $taskName = 'PeerimeterMaintUpdateE2E'
    & schtasks.exe /Create /F /RU SYSTEM /SC ONCE /ST 00:00 /TN $taskName /TR "`"$Agent`" version" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'schtasks /Create failed' }
    & schtasks.exe /Query /TN $taskName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'schtasks /Query failed' }
    & schtasks.exe /Delete /F /TN $taskName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'schtasks /Delete failed' }

    Write-Output 'Maintenance native CI check passed on Windows.'
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
