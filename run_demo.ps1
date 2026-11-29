# One-command live demo (Windows PowerShell).
#   .\run_demo.ps1
#
# 1. checks make, the venv and Locust (installs Locust the first time)
# 2. starts Docker Desktop if it isn't running
# 3. pauses the portfolio site, which also uses port 8080
# 4. moves old verdicts aside, so the demo starts with no confirmed attackers
# 5. starts the containers and opens a live log window (nginx access log + agent output)
# 6. runs `make`: Juice Shop + Telegram windows, benign traffic, dir scan, brute force
# 7. after you tap a button, scans again: R4 raises it to high and Block IP appears
# 8. shuts the demo down and brings the portfolio back (even if the demo failed)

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
    # loops so the pane survives the agent restart in the R4 step, and closes once the agent is gone
    $agent = ConvertTo-EncodedCommand "Write-Host 'agent: detections and alerts' -ForegroundColor Cyan; while (`$true) { docker compose logs -f --tail 5 agent; Start-Sleep 2; if (-not (docker compose ps -q agent)) { exit 0 } }"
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

    # Verdicts from earlier runs would make both demo IPs known attackers (R4), so the scan
    # would start at high. Move them aside (not deleted) so the demo starts from medium.
    Step "Starting with no confirmed attackers"
    foreach ($f in "data\feedback.jsonl", "data\nginx_deny.dryrun.conf") {
        if (Test-Path $f) {
            Move-Item $f "$f.old" -Force
            Write-Host "  moved $f to $f.old"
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
    Write-Host "Tap 'Notify developer' on the directory-scan alert (medium, no Block IP)."
    $again = Read-Host "Then press Enter to scan again and show the graph raise it to high (or type s to skip)"
    if ($again -ne "s") {
        Step "Knowledge changes the recommendation (rule R4)"
        # a fresh detector, otherwise the repeat scan is folded into the first alert (5-minute cooldown);
        # the agent reloads the confirmed attacker from data/feedback.jsonl when it starts
        docker compose restart agent | Out-Null
        Start-Sleep -Seconds 5
        & $py src/attacks/dir_scan.py --ground-truth data/demo_ground_truth.jsonl
        Write-Host "The new alert should be HIGH with Block IP offered: a person confirmed this IP, so R4 raised it."
    }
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
