param(
    [string]$Revision = "main",
    [string]$WorkerName = "cloudflarebestip-proxyip-checker"
)

$ErrorActionPreference = "Stop"
$source = "https://raw.githubusercontent.com/cmliu/CF-Workers-CheckProxyIP/$Revision/_worker.js"
$target = Join-Path $PSScriptRoot "_worker.upstream.js"

Write-Host "Fetching CMLiu CF-Workers-CheckProxyIP source ($Revision)..."
Invoke-WebRequest -Uri $source -OutFile $target
if (-not (Test-Path $target) -or (Get-Item $target).Length -lt 10000) {
    throw "Downloaded upstream Worker source is missing or unexpectedly small."
}
$upstreamText = Get-Content -Raw -Path $target
if ($upstreamText -notmatch 'export default' -or $upstreamText -notmatch 'cloudflare:sockets') {
    throw "Downloaded source is not the expected socket-capable Module Worker entry."
}

Push-Location $PSScriptRoot
try {
    Write-Host "Deploying API-only Worker $WorkerName..."
    npx wrangler deploy --name $WorkerName
} finally {
    Pop-Location
}

Write-Host "Deployment finished. Configure the root Worker URL in CloudflareBestIP (API protocol: auto/CMLiu)."
Write-Host "Optional authentication: npx wrangler secret put API_TOKEN"
