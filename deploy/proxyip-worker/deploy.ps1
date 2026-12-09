param(
    [string]$WorkerName = "cloudflarebestip-proxyip-checker"
)

$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    if (-not (Get-Command npx -ErrorAction SilentlyContinue)) {
        throw "未找到 npx。请先安装 Node.js 20 或更高版本。"
    }

    if (-not (Test-Path "$PSScriptRoot/worker-api.js" -PathType Leaf) -or -not (Test-Path "$PSScriptRoot/tls-client.js" -PathType Leaf) -or -not (Test-Path "$PSScriptRoot/wrangler.toml" -PathType Leaf)) {
        throw "worker-api.js、tls-client.js 或 wrangler.toml 不存在。"
    }
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        throw "未找到 Node.js。请安装 Node.js 20 或更高版本。"
    }
    node --check "$PSScriptRoot/tls-client.js"
    if ($LASTEXITCODE -ne 0) { throw "tls-client.js 语法检查失败" }
    node --check "$PSScriptRoot/worker-api.js"
    if ($LASTEXITCODE -ne 0) {
        throw "Worker JavaScript 语法检查失败。"
    }

    Write-Host "检查 CloudflareBestIP ProxyIP Worker：$WorkerName"
    npx --yes wrangler@4 deploy --dry-run --config "$PSScriptRoot/wrangler.toml" --name $WorkerName
    if ($LASTEXITCODE -ne 0) {
        throw "Wrangler 预检查失败，退出码：$LASTEXITCODE"
    }

    Write-Host "部署 CloudflareBestIP 独立 ProxyIP Worker：$WorkerName"
    npx --yes wrangler@4 deploy --config "$PSScriptRoot/wrangler.toml" --name $WorkerName
    if ($LASTEXITCODE -ne 0) {
        throw "Wrangler 部署失败，退出码：$LASTEXITCODE"
    }

    Write-Host "部署完成。将 Worker 根地址填写到 CloudflareBestIP 的 ProxyIP 检测设置中。"
    Write-Host "可选鉴权：npx --yes wrangler@4 secret put API_TOKEN --config `"$PSScriptRoot/wrangler.toml`""
} finally {
    Pop-Location
}
