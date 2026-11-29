# One-command live demo (Windows PowerShell).
#   .\run_demo.ps1
#
# 1. checks make, the venv and Locust (installs Locust the first time)
# 2. starts Docker Desktop if it isn't running
# 3. pauses the portfolio site, which also uses port 8080
# 4. runs `make`: Docker stack, Juice Shop + Telegram windows, benign traffic, dir scan, brute force
# 5. waits while you tap the Telegram buttons, then shuts the demo down
# 6. brings the portfolio back (even if the demo failed)

Set-Location $PSScriptRoot
$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$portfolio = @("matylerb-portfolio", "cloudflared-tunnel")   # containers that hold port 8080 on this laptop

# make was installed with winget; reload PATH so a terminal opened before that still finds it
$env:Path = [Environment]::GetEnvironmentVariable("Path", "User") + ";" + [Environment]::GetEnvironmentVariable("Path", "Machine")

function Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Cyan }

Step "Checking tools"
if (-not (Test-Path $py)) { throw "No .venv in this folder. Create it first." }
if (-not (Get-Command make -ErrorAction SilentlyContinue)) { throw "make not found. Install it with: winget install ezwinports.make" }
& $py -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('locust') else 1)"
if ($LASTEXITCODE -ne 0) {
    Step "Installing Locust (first run only)"
    & $py -m pip install "locust>=2.31,<3"
    if ($LASTEXITCODE -ne 0) { throw "Locust didn't install (see above)." }
}

Step "Checking Docker"
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Starting Docker Desktop..."
    Start-Process "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Seconds 3
        docker info *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
    }
    if (-not $ready) { throw "Docker didn't start within 2 minutes. Open Docker Desktop and look for an error." }
}

$paused = @()
try {
    Step "Freeing port 8080 (pausing the portfolio)"
    foreach ($name in $portfolio) {
        if (docker ps -q --filter "name=^$name$") {
            docker stop $name | Out-Null
            $paused += $name
            Write-Host "  paused $name"
        }
    }

    Step "Running the demo"
    make "PYTHON=$py"
    if ($LASTEXITCODE -ne 0) { throw "make failed (see above)." }

    Step "Attacks finished"
    Write-Host "The agent is still running, so you can tap the Telegram buttons now."
    Write-Host "Agent output: docker compose logs agent (in another terminal)"
    Read-Host "Press Enter to shut the demo down"
}
finally {
    Step "Shutting down"
    docker compose down
    foreach ($name in $paused) {
        docker start $name | Out-Null
        Write-Host "  restarted $name"
    }
}
