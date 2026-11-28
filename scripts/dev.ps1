[CmdletBinding()]
param(
    [ValidateSet("server", "web", "build", "test")]
    [string]$Mode = "server",
    [string]$Listen = "127.0.0.1:25774"
)

$ErrorActionPreference = "Stop"
$repo = Split-Path $PSScriptRoot -Parent
$webRepo = Join-Path $repo "third_party/komari-web"

function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Program failed with exit code $LASTEXITCODE."
    }
}

Push-Location $repo
try {
    if (-not (Test-Path (Join-Path $webRepo "package.json"))) {
        Invoke-Checked git @("submodule", "update", "--init", "--recursive")
    }
    if ($Mode -eq "web") {
        Invoke-Checked node @("scripts/build-frontend.cjs", "--check-only")
        Invoke-Checked npm.cmd @("--prefix", $webRepo, "ci", "--no-audit")
        Invoke-Checked npm.cmd @("--prefix", $webRepo, "run", "dev")
    } else {
        $env:GOTOOLCHAIN = "go" + (Get-Content -Raw .go-version).Trim()
        $env:CGO_ENABLED = "1"
        if (-not $env:CC) { $env:CC = "zig cc" }
        if ($Mode -eq "build" -or
            -not (Test-Path "web/public/systemUI/dist/index.html") -or
            -not (Test-Path "web/public/bundledThemes/default/dist/index.html")) {
            Invoke-Checked node @("scripts/build-frontend.cjs", "--install")
        }
        switch ($Mode) {
            "build" {
                New-Item -ItemType Directory -Force -Path "bin" | Out-Null
                Invoke-Checked go @("build", "-trimpath", "-o", "bin/komari.exe", ".")
            }
            "test" { Invoke-Checked go @("test", "./...") }
            "server" { Invoke-Checked go @("run", ".", "server", "-l", $Listen) }
        }
    }
} finally {
    Pop-Location
}
