[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Config = "Release",
    [switch]$Test,
    [switch]$Clean,
    [switch]$SelfCheck,
    [switch]$Package,
    [switch]$Run
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$SlnPath = Join-Path $RootDir "KerkenezVault.slnx"
$AppProj = Join-Path $RootDir "src\KerkenezVault\KerkenezVault.csproj"
$PublishDir = Join-Path $RootDir "publish\win-x64"
$DistDir = Join-Path $RootDir "dist"

if ($Clean) {
    Write-Host "Cleaning build outputs ($Config)..." -ForegroundColor Cyan
    & dotnet clean $SlnPath -c $Config | Out-Null
    if (Test-Path $PublishDir) { Remove-Item -Recurse -Force $PublishDir }
    if (Test-Path $DistDir) { Remove-Item -Recurse -Force $DistDir }
}

if ($Test) {
    Write-Host "Running KerkenezVault tests ($Config)..." -ForegroundColor Cyan
    & dotnet test $SlnPath -c $Config
    if ($LASTEXITCODE -ne 0) {
        throw "Tests failed with exit code $LASTEXITCODE."
    }
}

Write-Host "Publishing KerkenezVault NativeAOT ($Config, win-x64)..." -ForegroundColor Cyan
& dotnet publish $AppProj -c $Config -r win-x64 -o $PublishDir
if ($LASTEXITCODE -ne 0) {
    throw "Publish failed with exit code $LASTEXITCODE."
}

$ExePath = Join-Path $PublishDir "KerkenezVault.exe"
if (-not (Test-Path $ExePath)) {
    throw "Expected binary not found at $ExePath"
}

$SizeMB = [Math]::Round((Get-Item $ExePath).Length / 1MB, 2)
Write-Host "Built: $ExePath ($SizeMB MB)" -ForegroundColor Green

if ($SelfCheck) {
    Write-Host "Running NativeAOT --self-check..." -ForegroundColor Cyan
    $Proc = Start-Process -FilePath $ExePath -ArgumentList "--self-check" -Wait -PassThru
    if ($Proc.ExitCode -ne 0) {
        throw "--self-check failed with exit code $($Proc.ExitCode)."
    }
    Write-Host "Self-check passed (exit 0)." -ForegroundColor Green
}

if ($Package) {
    $StageDir = Join-Path $DistDir "stage"
    if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
    New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

    Copy-Item $ExePath (Join-Path $StageDir "KerkenezVault.exe")
    if (Test-Path (Join-Path $RootDir "README.md")) {
        Copy-Item (Join-Path $RootDir "README.md") (Join-Path $StageDir "README.md")
    }
    if (Test-Path (Join-Path $RootDir "LICENSE")) {
        Copy-Item (Join-Path $RootDir "LICENSE") (Join-Path $StageDir "LICENSE")
    }

    $ZipName = "KerkenezVault-win-x64.zip"
    $ZipPath = Join-Path $DistDir $ZipName
    if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
    Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipPath -CompressionLevel Optimal
    Remove-Item -Recurse -Force $StageDir

    $ExeHash = (Get-FileHash $ExePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $ZipHash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $SumsPath = Join-Path $DistDir "SHA256SUMS.txt"
    @(
        "$ExeHash *KerkenezVault.exe"
        "$ZipHash *$ZipName"
    ) | Set-Content -Path $SumsPath -Encoding ascii

    Write-Host "Packaged: $ZipPath" -ForegroundColor Green
    Write-Host "Checksums: $SumsPath" -ForegroundColor Green
}

if ($Run) {
    Write-Host "Launching $ExePath..." -ForegroundColor Cyan
    Start-Process -FilePath $ExePath
}
