param(
    [switch]$NoDownload
)

$ErrorActionPreference = 'Stop'
$version = '36.2'
$installRoot = Join-Path $PSScriptRoot '..\.tools\protoc-36.2'
$protoc = Join-Path $installRoot 'bin\protoc.exe'
$expectedSha256 = 'F0C128DC0D8492ECEECE83BB459A4C0E316764B929FFBF1AA416357FD644EDD3'

if ($env:PROTOC) {
    if (-not (Test-Path -LiteralPath $env:PROTOC -PathType Leaf)) {
        throw "PROTOC points to a missing file: '$env:PROTOC'"
    }
    $protoc = (Resolve-Path -LiteralPath $env:PROTOC).Path
}
elseif ($command = Get-Command 'protoc.exe' -CommandType Application -ErrorAction SilentlyContinue) {
    $protoc = $command.Source
}

if (Test-Path -LiteralPath $protoc -PathType Leaf) {
    $reportedVersion = (& $protoc --version).Trim()
    if ($LASTEXITCODE -ne 0 -or $reportedVersion -ne "libprotoc $version") {
        if ($env:PROTOC) {
            throw "Expected libprotoc $version at '$protoc'; got '$reportedVersion'."
        }
        $protoc = Join-Path $installRoot 'bin\protoc.exe'
    }
    else {
        $env:PROTOC = (Resolve-Path -LiteralPath $protoc).Path
        Write-Host "Using $reportedVersion ($env:PROTOC)"
        return
    }
}

if (-not (Test-Path -LiteralPath $protoc -PathType Leaf)) {
    if ($NoDownload) {
        throw "protoc $version is not installed at '$protoc'. Run .\scripts\setup-protoc.ps1 to download it."
    }

    $archive = Join-Path ([IO.Path]::GetTempPath()) "pulse-protoc-$version-$PID.zip"
    $staging = Join-Path ([IO.Path]::GetTempPath()) "pulse-protoc-$version-$PID"
    try {
        Invoke-WebRequest `
            -Uri "https://github.com/protocolbuffers/protobuf/releases/download/v$version/protoc-$version-win64.zip" `
            -OutFile $archive
        $actualSha256 = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
        if ($actualSha256 -ne $expectedSha256) {
            throw "protoc archive SHA-256 mismatch: expected $expectedSha256, received $actualSha256"
        }

        Expand-Archive -LiteralPath $archive -DestinationPath $staging
        New-Item -ItemType Directory -Path (Split-Path -Parent $protoc) -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $staging 'bin\protoc.exe') -Destination $protoc
        Copy-Item -LiteralPath (Join-Path $staging 'include') -Destination (Join-Path $installRoot 'include') -Recurse
    }
    finally {
        Remove-Item -LiteralPath $archive, $staging -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$reportedVersion = (& $protoc --version).Trim()
if ($LASTEXITCODE -ne 0 -or $reportedVersion -ne "libprotoc $version") {
    throw "Expected libprotoc $version at '$protoc'; got '$reportedVersion'."
}

$env:PROTOC = (Resolve-Path -LiteralPath $protoc).Path
Write-Host "Using $reportedVersion ($env:PROTOC)"
