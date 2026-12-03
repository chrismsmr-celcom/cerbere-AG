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

function Test-PortAvailable([int]$Port) {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
    try {
        $listener.Start()
        return $true
    }
    catch {
        return $false
    }
    finally {
        $listener.Stop()
    }
}

# Keep port 8080 when available; otherwise select the next free port.
$cerberePort = 8080
while (-not (Test-PortAvailable $cerberePort)) {
    $cerberePort++
    if ($cerberePort -gt 8099) {
        throw "No free TCP port found between 8080 and 8099."
    }
}

$lines = Get-Content -LiteralPath $templatePath -Encoding UTF8
$output = foreach ($line in $lines) {
    if ($line -match '^CERBERE_PORT=') {
        "CERBERE_PORT=$cerberePort"
    }
    elseif ($line -match '^AGENTGUARD_PUBLIC_URL=') {
        "AGENTGUARD_PUBLIC_URL=http://localhost:$cerberePort"
    }
    elseif ($line -match '^AGENTGUARD_CORS_ORIGINS=') {
        "AGENTGUARD_CORS_ORIGINS=http://localhost:$cerberePort"
    }
    elseif ($line -match '^([A-Z0-9_]+)=__GENERATE__        $name = $Matches[1]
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
Write-Host "Cerbere will be available at http://localhost:$cerberePort"
Write-Host "Keep .env private. Do not commit or share it."
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. docker compose up -d --build --force-recreate"
Write-Host "  2. docker compose exec collector python -m collector.cli create-admin --email you@company.com"
Write-Host "  3. Open http://localhost:8080/login"
) {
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
Write-Host "  1. docker compose up -d --build"
Write-Host "  2. docker compose exec collector python -m collector.cli create-admin --email you@company.com"
Write-Host "  3. Open http://localhost:8080/login"
) {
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
Write-Host "Cerbere will be available at http://localhost:$cerberePort"
Write-Host "Keep .env private. Do not commit or share it."
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. docker compose up -d --build --force-recreate"
Write-Host "  2. docker compose exec collector python -m collector.cli create-admin --email you@company.com"
Write-Host "  3. Open http://localhost:8080/login"
) {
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
Write-Host "  1. docker compose up -d --build"
Write-Host "  2. docker compose exec collector python -m collector.cli create-admin --email you@company.com"
Write-Host "  3. Open http://localhost:8080/login"
