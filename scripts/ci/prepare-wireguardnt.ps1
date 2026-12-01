param([Parameter(Mandatory=$true)][string]$Destination)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$work = Join-Path $env:RUNNER_TEMP ('wireguardnt-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $zip = Join-Path $work 'wireguard-nt.zip'
    Invoke-WebRequest 'https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip' -OutFile $zip
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne 'DCEB30A9BC4BE48CCE0F74160FC88A585A2C2627366E8F846FC6658F9038DACE') { throw 'Official WireGuardNT archive checksum mismatch' }
    Expand-Archive $zip (Join-Path $work 'unpacked')
    $arch = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) { 'X64' { 'amd64' } 'Arm64' { 'arm64' } default { throw 'Unsupported test architecture' } }
    $dll = Join-Path $work "unpacked/wireguard-nt/bin/$arch/wireguard.dll"
    if ((Get-AuthenticodeSignature $dll).Status -ne 'Valid') { throw 'WireGuardNT signature invalid' }
    Copy-Item $dll (Join-Path $Destination 'wireguard.dll')
    $wintunZip = Join-Path $work 'wintun.zip'
    Invoke-WebRequest 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $wintunZip
    if ((Get-FileHash $wintunZip -Algorithm SHA256).Hash -ne '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51') { throw 'Official Wintun archive checksum mismatch' }
    Expand-Archive $wintunZip (Join-Path $work 'wintun')
    $wintun = Join-Path $work "wintun/wintun/bin/$arch/wintun.dll"
    if ((Get-AuthenticodeSignature $wintun).Status -ne 'Valid') { throw 'Wintun signature invalid' }
    Copy-Item $wintun (Join-Path $Destination 'wintun.dll')
    Write-Output 'Prepared pinned, signed WireGuardNT and Wintun DLLs beside the agent; no WireGuard application/MSI installed.'
} finally { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue }
