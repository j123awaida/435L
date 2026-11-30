# Circuit breaker demonstration against the Docker deployment (Mohammad Nasrallah, Sprint II).
#   .\scripts\sprint2\demo_circuit.ps1 -Phase open      stop Service 4 and watch closed -> open
#   .\scripts\sprint2\demo_circuit.ps1 -Phase recover   start Service 4 and watch open -> half_open -> closed
# The admin password is read from the git-ignored private environment and is never printed.
param([ValidateSet('open', 'recover')][string]$Phase = 'open')
$ErrorActionPreference = 'Stop'
$environment = Get-Content 'data\sprint2-newman-private.environment.json' -Raw | ConvertFrom-Json
$password = ($environment.values | Where-Object key -eq 'admin_password').value
$login = Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:18000/Hassan-Nasrallah/users/login' `
    -ContentType 'application/json' -Body (@{ username = 'admin'; password = $password } | ConvertTo-Json)
$headers = @{ Authorization = "Bearer $($login.access_token)" }
$reports = 'http://127.0.0.1:18006/Mohammad-Nasrallah/reports'

function Show-ThreatReport($label) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $report = Invoke-RestMethod -Uri "$reports/threats" -Headers $headers
    $watch.Stop()
    $source = $report.sources | Where-Object name -eq 'threats'
    '{0,-28} HTTP 200  {1,6} ms  total_threats={2,-4} origin={3,-8} circuit={4}' -f $label, $watch.ElapsedMilliseconds, `
        $report.total_threats, $source.origin, $source.circuit
    if ($source.origin -eq 'database') { "{0,-28} detail: {1}" -f '', $source.detail }
}

function Show-Breaker {
    $breaker = (Invoke-RestMethod -Uri "$reports/circuits" -Headers $headers) | Where-Object name -eq 'threats'
    "GET /reports/circuits (threats): state=$($breaker.state) consecutive_failures=$($breaker.consecutive_failures)/" +
        "$($breaker.failure_threshold) retry_after_seconds=$($breaker.retry_after_seconds) last_error=$($breaker.last_error)"
    if ($breaker.transitions) {
        $breaker.transitions | ForEach-Object { '    transition {0,-9} -> {1,-9} at {2}' -f $_.from, $_.to,
            ([DateTimeOffset]::FromUnixTimeMilliseconds([long]($_.at * 1000)).ToLocalTime().ToString('HH:mm:ss')) }
    }
}

if ($Phase -eq 'open') {
    Show-ThreatReport 'Service 4 up'
    Show-Breaker
    ''
    '> docker compose stop threat-intelligence'
    cmd /c 'docker compose stop threat-intelligence 2>&1'
    1..5 | ForEach-Object { Show-ThreatReport "Service 4 down, request $_" }
    ''
    Show-Breaker
} else {
    Show-Breaker
    '> docker compose start threat-intelligence'
    cmd /c 'docker compose start threat-intelligence 2>&1'
    Start-Sleep -Seconds 4
    Show-ThreatReport 'Service 4 back, still open'
    $wait = [math]::Ceiling(((Invoke-RestMethod -Uri "$reports/circuits" -Headers $headers) |
        Where-Object name -eq 'threats').retry_after_seconds) + 1
    "Waiting $wait s for the recovery timeout (CIRCUIT_RECOVERY_SECONDS) ..."
    Start-Sleep -Seconds $wait
    Show-ThreatReport 'Trial call (half_open)'
    Show-ThreatReport 'Next request'
    ''
    Show-Breaker
}
