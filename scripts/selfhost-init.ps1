# Generate a local .env file for a Cerbere AG self-hosted installation.
# Usage: .\scripts\selfhost-init.ps1
# Never overwrites an existing .env file.

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $repoRoot ".env"
$templatePath = Join-Path $repoRoot ".env.selfhost.example"

if (Test-Path -LiteralPath $envPath) {
    throw "A .env file already exists. It was not modified. Back it up before making any manual changes."
}
if (-not (Test-Path -LiteralPath $templatePath)) {
    throw "Missing template: $templatePath"
}

function New-CerbereSecret {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    }
    finally {
        $rng.Dispose()
    }
    return [System.BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant()
}

$lines = Get-Content -LiteralPath $templatePath -Encoding UTF8
$output = foreach ($line in $lines) {
    if ($line -match '^([A-Z0-9_]+)=__GENERATE__$') {
        $name = $Matches[1]
        $secret = New-CerbereSecret
        if ($name -eq "AGENTGUARD_API_KEY") {
            "$name=ag-$secret"
        }
        else {
            "$name=$secret"
        }
    }
    else {
        $line
    }
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText($envPath, (($output -join "`n") + "`n"), $utf8NoBom)

Write-Host "Created .env with fresh random secrets."
Write-Host "Keep .env private. Do not commit or share it."
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. docker compose pull"\nWrite-Host "     docker compose up -d"
Write-Host "  2. docker compose exec collector python -m collector.cli create-admin --email you@company.com"
Write-Host "  3. Open http://localhost:8080/login"
