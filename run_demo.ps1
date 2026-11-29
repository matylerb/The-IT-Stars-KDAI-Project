# One-command live demo (Windows PowerShell).
#   .\run_demo.ps1
#
# 1. checks make, the venv and Locust (installs Locust the first time)
# 2. starts Docker Desktop if it isn't running
# 3. pauses the portfolio site, which also uses port 8080
# 4. starts the containers and opens a live log window (nginx access log + agent output)
# 5. runs `make`: Juice Shop + Telegram windows, benign traffic, dir scan, brute force
# 6. waits while you tap the Telegram buttons, then shuts the demo down
# 7. brings the portfolio back (even if the demo failed)

Set-Location $PSScriptRoot
$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
$portfolio = @("matylerb-portfolio", "cloudflared-tunnel")   # containers that hold port 8080 on this laptop

# make was installed with winget; reload PATH so a terminal opened before that still finds it
$env:Path = [Environment]::GetEnvironmentVariable("Path", "User") + ";" + [Environment]::GetEnvironmentVariable("Path", "Machine")

function Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Cyan }

# A command for a new PowerShell window, as base64, so no quoting or ';' can break it
function ConvertTo-EncodedCommand($text) { [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text)) }

# One window, two panes: nginx's raw access log on top, the agent's detections and alerts below.
# Each pane closes by itself when `docker compose down` stops its container.
function Open-LogWindow {
    $nginx = ConvertTo-EncodedCommand "Write-Host 'nginx access log: one line per request to Juice Shop' -ForegroundColor Cyan; docker compose exec -T nginx tail -n 0 -F /var/log/nginx/access.log; exit 0"
    $agent = ConvertTo-EncodedCommand "Write-Host 'agent: detections and alerts' -ForegroundColor Cyan; docker compose logs -f --tail 5 agent; exit 0"
    $ps = "powershell -NoLogo -NoProfile -EncodedCommand"
    if (Get-Command wt -ErrorAction SilentlyContinue) {          # Windows Terminal: split panes
        Start-Process wt -ArgumentList "-w new --title `"nginx access log`" -d `"$PSScriptRoot`" $ps $nginx ; split-pane -H --title agent -d `"$PSScriptRoot`" $ps $agent"
    } else {                                                     # plain PowerShell: two windows
        Start-Process powershell -WorkingDirectory $PSScriptRoot -ArgumentList "-NoLogo -NoProfile -EncodedCommand $nginx"
        Start-Process powershell -WorkingDirectory $PSScriptRoot -ArgumentList "-NoLogo -NoProfile -EncodedCommand $agent"
    }
}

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

    Step "Starting the containers"
    docker compose up -d --build
    if ($LASTEXITCODE -ne 0) { throw "docker compose up failed (see above)." }

    Step "Opening the live log window"
    Open-LogWindow

    Step "Running the demo"
    make "PYTHON=$py"                     # its own `docker compose up` is now a quick no-op
    if ($LASTEXITCODE -ne 0) { throw "make failed (see above)." }

    Step "Attacks finished"
    Write-Host "The agent is still running, so you can tap the Telegram buttons now."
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
