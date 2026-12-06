$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'setup-protoc.ps1')

Push-Location (Join-Path $PSScriptRoot '..')
try {
    cargo test --workspace --locked
    if ($LASTEXITCODE -ne 0) {
        throw "cargo test failed with exit code $LASTEXITCODE"
    }
}
finally {
    Pop-Location
}
