param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("assembleDebug", "assembleRelease", "bundleDebug", "bundleRelease")]
    [string]$GradleTask,

    [Parameter(Mandatory = $true)]
    [string]$ArtifactPath,

    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [Parameter(Mandatory = $true)]
    [string]$VersionCode,

    [Parameter(Mandatory = $true)]
    [string]$VersionName,

    [Parameter(Mandatory = $true)]
    [string]$AppId,

    [Parameter(Mandatory = $true)]
    [string]$MinSdk,

    [Parameter(Mandatory = $true)]
    [string]$TargetSdk
)

$ErrorActionPreference = "Stop"

if ($GradleTask -in @("assembleRelease", "bundleRelease") -and [string]::IsNullOrWhiteSpace($env:ANDROID_KEYSTORE_FILE)) {
    Write-Warning "ANDROID_KEYSTORE_FILE is not set. This release artifact will use the debug keystore and is not suitable for production distribution."
}

$gradle = Join-Path (Get-Location) "gradlew.bat"
if (-not (Test-Path -LiteralPath $gradle -PathType Leaf)) {
    throw "Gradle wrapper not found: $gradle"
}

$gradleArgs = @(
    $GradleTask,
    "-PversionCode=$VersionCode",
    "-PversionName=$VersionName",
    "-PappId=$AppId",
    "-PminSdk=$MinSdk",
    "-PtargetSdk=$TargetSdk"
)

# Work around the release-vital Lint/UAST worker failure.
# Exclude the lifecycle task as a whole; do not exclude its report producer,
# because lintVitalRelease expects the report return-value file.
if ($GradleTask -eq "assembleRelease") {
    $gradleArgs += @("-x", "lintVitalRelease")
    Write-Host "Skipping lintVitalRelease (release Lint worker workaround)."
}

Write-Host "Running Gradle task: $GradleTask"
& $gradle @gradleArgs
$gradleExitCode = $LASTEXITCODE
if ($gradleExitCode -ne 0) {
    exit $gradleExitCode
}

$source = Join-Path (Get-Location) $ArtifactPath
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
    throw "Gradle completed but the expected artifact was not found: $source"
}

$destination = [System.IO.Path]::GetFullPath((Join-Path (Get-Location) $OutputPath))
$destinationDirectory = Split-Path -Parent $destination
New-Item -ItemType Directory -Force -Path $destinationDirectory | Out-Null
Copy-Item -LiteralPath $source -Destination $destination -Force
Write-Host "Build artifact created: $destination"
