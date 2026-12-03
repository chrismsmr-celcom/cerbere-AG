# Generate a local .env file for a Cerbere AG self-hosted installation.
# Usage: .\\scripts\\selfhost-init.ps1
# Use -UpdateExisting to update only the host port and local URLs in an existing .env.

param(
    [switch]$UpdateExisting
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$envPath = Join-Path $repoRoot ".env"
$templatePath = Join-Path $repoRoot ".env.selfhost.example"

if ((Test-Path -LiteralPath $envPath) -and -not $UpdateExisting) {
    throw "A .env file already exists. It was not modified. Use -UpdateExisting to change only the host port and local URLs."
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

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

if (Test-Path -LiteralPath $envPath) {
    # Existing installations keep their credentials and database password.
    $existingLines = Get-Content -LiteralPath $envPath -Encoding UTF8
    $hasPort = $false
    $hasPublicUrl = $false
    $hasCorsOrigins = $false
    $updatedLines = foreach ($line in $existingLines) {
        if ($line -match '^CERBERE_PORT=') {
            $hasPort = $true
            "CERBERE_PORT=$cerberePort"
        }
        elseif ($line -match '^AGENTGUARD_PUBLIC_URL=') {
            $hasPublicUrl = $true
            "AGENTGUARD_PUBLIC_URL=http://localhost:$cerberePort"
        }
        elseif ($line -match '^AGENTGUARD_CORS_ORIGINS=') {
            $hasCorsOrigins = $true
            "AGENTGUARD_CORS_ORIGINS=http://localhost:$cerberePort"
        }
        else {
            $line
        }
    }
    if (-not $hasPort) {
        $updatedLines = @("CERBERE_PORT=$cerberePort") + @($updatedLines)
    }
    if (-not $hasPublicUrl) {
        $updatedLines += "AGENTGUARD_PUBLIC_URL=http://localhost:$cerberePort"
    }
    if (-not $hasCorsOrigins) {
        $updatedLines += "AGENTGUARD_CORS_ORIGINS=http://localhost:$cerberePort"
    }

    $tempPath = "$envPath.tmp"
    [System.IO.File]::WriteAllText($tempPath, (($updatedLines -join "`n") + "`n"), $utf8NoBom)
    Move-Item -LiteralPath $tempPath -Destination $envPath -Force

    Write-Host "Updated the host port and local URLs in the existing .env."
    Write-Host "Existing secrets and database credentials were preserved."
    Write-Host "Cerbere will be available at http://localhost:$cerberePort"
    exit 0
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
    elseif ($line -match '^([A-Z0-9_]+)=__GENERATE__$') {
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

[System.IO.File]::WriteAllText($envPath, (($output -join "`n") + "`n"), $utf8NoBom)

Write-Host "Created .env with fresh random secrets."
Write-Host "Cerbere will be available at http://localhost:$cerberePort"
Write-Host "Keep .env private. Do not commit or share it."
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. docker compose up -d --build --force-recreate"
Write-Host "  2. docker compose exec collector python -m collector.cli create-admin --email you@company.com"
Write-Host "  3. Open http://localhost:$cerberePort/login"
