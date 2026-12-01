# Capture every Sprint II evidence screenshot for Services 4-6 (Mohammad Nasrallah).
# Each shot really runs its command in a new console window and captures the window afterwards.
#   .\scripts\sprint2\capture_all.ps1                 all groups
#   .\scripts\sprint2\capture_all.ps1 -Only docker    one group: build, test, docker, profile, http, enhance, git
#   .\scripts\sprint2\capture_all.ps1 -Resume          skip screenshots that already exist
param([string[]]$Only = @('build', 'test', 'docker', 'profile', 'http', 'enhance', 'git'), [switch]$Resume)
$ErrorActionPreference = 'Continue'
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..\..'))
$py = '..\..\.venv\Scripts\python.exe'
$rootPy = '.venv\Scripts\python.exe'
$services = @(
    @{ id = 's4'; dir = 'services\threat_intelligence'; profile = 'threats'; container = 'threat-intelligence' },
    @{ id = 's5'; dir = 'services\audit_logging'; profile = 'logs'; container = 'audit-logging' },
    @{ id = 's6'; dir = 'services\security_reports'; profile = 'reports'; container = 'security-reports' }
)
function Shot($name, $command, $dir = '.', $lines = 46, $cols = 160) {
    if ($Resume -and (Test-Path "evidence\sprint2\screenshots\$name.png")) { Write-Host "[skip] $name"; return }
    Write-Host "[capture] $name" -ForegroundColor Cyan
    & .\scripts\sprint2\shoot.ps1 -Name $name -Command $command -WorkDir $dir -Lines $lines -Cols $cols
}
function Postman($name, $arguments, $lines = 46) {
    Shot $name "$rootPy -m scripts.sprint2.run_postman $arguments" '.' $lines 150
}

if ($Only -contains 'build') {
    foreach ($s in $services) {
        Shot "$($s.id)-01-make-help" 'make help' $s.dir 16 120
        Shot "$($s.id)-02-make-build" 'make build 2>&1 | Where-Object { $_ -notmatch ''could not migrate app data'' }' $s.dir 48
        Shot "$($s.id)-03-build-artifacts" ("Get-ChildItem target\dist -Recurse -Include *.whl,*.tar.gz | Format-Table Name, Length, LastWriteTime -AutoSize; " +
            "$py -m zipfile -l (Get-ChildItem target\dist -Recurse -Filter *.whl).FullName; " +
            "Get-ChildItem target\reports | Format-Table Name, Length -AutoSize") $s.dir 46
        Shot "$($s.id)-04-make-clean" 'make clean; Get-ChildItem -Name' $s.dir 18 120
    }
}
if ($Only -contains 'test') {
    foreach ($s in $services) {
        Shot "$($s.id)-05-pytest-verbose-top" "$py -m pytest -v -p no:randomly 2>&1 | Select-Object -First 44" $s.dir 47
        Shot "$($s.id)-06-make-test" 'make test 2>&1 | Select-Object -Last 44' $s.dir 47
        Shot "$($s.id)-07-make-coverage" 'make coverage 2>&1 | Where-Object { $_ -notmatch ''Deprecat|from starlette|^\s*$'' }' $s.dir 30
    }
}
if ($Only -contains 'docker') {
    Shot 'dk-01-compose-build' 'docker compose build --progress plain threat-intelligence 2>&1 | Select-Object -Last 40' '.' 44
    foreach ($s in $services) { Shot "$($s.id)-08-make-docker-build" 'make docker-build 2>&1 | Select-Object -Last 22' $s.dir 26 }
    Shot 'dk-02-images' 'docker images --filter "reference=mohammad/*" --format "table {{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedSince}}"' '.' 12 130
    Shot 'dk-03-up-and-ps' 'cmd /c "docker compose --profile team up -d 2>&1"; docker compose ps --format "table {{.Service}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"' '.' 26 175
    Shot 'dk-04-network' ('docker network ls --filter name=mohammad; docker network inspect mohammad-security-net --format "{{range .Containers}}{{.Name}}  {{.IPv4Address}}{{println}}{{end}}"; ' +
        'docker compose exec security-reports python -c "import urllib.request as u; print(u.urlopen(''http://threat-intelligence:8004/Mohammad-Nasrallah/health'').read().decode())"') '.' 20 140
    Shot 'dk-05-volume' ('docker volume inspect mohammad-security-data; docker compose exec threat-intelligence ls -la /srv/data') '.' 28 130
    Shot 'dk-06-ports' ('foreach ($p in 18004, 18005, 18006) { "GET http://127.0.0.1:$p/Mohammad-Nasrallah/health -> " + (Invoke-WebRequest "http://127.0.0.1:$p/Mohammad-Nasrallah/health" -UseBasicParsing).Content }; ' +
        'docker compose port threat-intelligence 8004; docker compose port audit-logging 8005; docker compose port security-reports 8006') '.' 12 140
    Shot 'dk-07-environment' ('docker compose exec security-reports printenv | Select-String "API_URL|CIRCUIT|RATE_LIMIT|DATABASE|FALLBACK|TIMEOUT|FAULT"; ' +
        'docker image inspect mohammad/security-reports:2.0.0 --format "Image Env: {{json .Config.Env}}"') '.' 24 170
    Shot 'dk-08-logs' 'docker compose logs --tail 6 threat-intelligence audit-logging security-reports' '.' 24 175
    # docker compose writes progress to stderr; cmd /c keeps PowerShell 5.1 from wrapping it as errors.
    Shot 'dk-09-stop-restart' ('cmd /c "docker compose stop audit-logging 2>&1"; docker compose ps audit-logging -a --format "table {{.Service}}\t{{.Status}}"; ' +
        'cmd /c "docker compose start audit-logging 2>&1"; Start-Sleep 12; docker compose ps audit-logging --format "table {{.Service}}\t{{.Status}}\t{{.Ports}}"; ' +
        'cmd /c "docker compose restart threat-intelligence 2>&1"; Start-Sleep 12; docker compose ps threat-intelligence --format "table {{.Service}}\t{{.Status}}"') '.' 26 140
    Shot 'dk-10-persistence' ('$count = { docker compose exec threat-intelligence python -c "import sqlite3; print(''threat rows on the volume:'', sqlite3.connect(''/srv/data/security.sqlite3'').execute(''SELECT COUNT(*) FROM threats'').fetchone()[0])" }; ' +
        '& $count; cmd /c "docker compose rm -sf threat-intelligence 2>&1"; cmd /c "docker compose up -d threat-intelligence 2>&1"; Start-Sleep 12; ' +
        'docker compose ps threat-intelligence --format "table {{.Name}}\t{{.Status}}\t{{.CreatedAt}}"; & $count') '.' 22 150
    Shot 'dk-11-compose-config' 'Get-Content docker-compose.yml | Select-Object -Skip 13 -First 44' '.' 46 120
}
if ($Only -contains 'profile') {
    foreach ($s in $services) {
        Shot "$($s.id)-09-make-profile" 'make profile 2>&1 | Where-Object { $_ -notmatch ''Deprecat|from starlette'' }' $s.dir 8 175
        Shot "$($s.id)-10-cprofile-before" "Get-Content ..\..\evidence\sprint2\profiling\$($s.profile)\before\cprofile_tottime.txt -TotalCount 24" $s.dir 26 170
        Shot "$($s.id)-11-cprofile-after" "Get-Content ..\..\evidence\sprint2\profiling\$($s.profile)\after\cprofile_tottime.txt -TotalCount 24" $s.dir 26 170
        Shot "$($s.id)-14-compare" "cd ..\..; $rootPy -m scripts.sprint2.compare_profiles $($s.profile)" $s.dir 18 150
    }
}
if ($Only -contains 'http') {
    $s4 = '"1 Service 4 status codes"'; $s5 = '"2 Service 5 status codes"'; $s6 = '"3 Service 6 status codes"'
    Postman 'http-s4-201-200' "$s4 ""201 Create threat indicator"" ""200 Retrieve threat indicator"""
    Postman 'http-s4-400-invalid-fields' "$s4 ""400 Invalid IP address and severity"""
    Postman 'http-s4-400-missing-fields' "$s4 ""400 Missing required fields"""
    Postman 'http-s4-400-malformed-json' "$s4 ""400 Malformed JSON body"""
    Postman 'http-s4-401' "$s4 ""401 Missing bearer token"" ""401 Invalid bearer token"""
    Postman 'http-s4-403' "$s4 ""403 Analyst cannot create indicators"" ""403 Employee cannot read threat intelligence"""
    Postman 'http-s4-404' "$s4 ""404 Threat indicator does not exist"" ""404 Unknown route"""
    Postman 'http-s4-409' "$s4 ""201 Create threat indicator"" ""409 Duplicate indicator"""
    Postman 'http-s5-201-200-idempotent' "$s5 ""201 Create audit log with Idempotency-Key"" ""200 Replayed Idempotency-Key returns the original"""
    Postman 'http-s5-400-unknown-user' "$s5 ""400 Referenced user does not exist"""
    Postman 'http-s5-400-dates' "$s5 ""400 Impossible calendar date"" ""400 Inverted date range"""
    Postman 'http-s5-401-403' "$s5 ""401 Missing bearer token"" ""403 Employee cannot search audit logs"" ""403 Analyst cannot list all logs"""
    Postman 'http-s5-404-409' "$s5 ""201 Create audit log with Idempotency-Key"" ""404 Audit log does not exist"" ""409 Idempotency-Key reused for a different payload"""
    Postman 'http-s6-200' "$s6 ""200 Summary report"""
    Postman 'http-s6-401-403-404' "$s6 ""401 Missing bearer token"" ""403 Analyst cannot generate reports"" ""404 Unknown report type"""
    # 500: fault injection is opt-in, so the three services are recreated with it enabled.
    $env:ENABLE_FAULT_INJECTION = 'true'
    docker compose up -d threat-intelligence audit-logging security-reports 2>&1 | Out-Null; Start-Sleep 15
    Postman 'http-500-s4' '"6 Internal server errors" "500 Service 4 unexpected error"'
    Postman 'http-500-s5' '"6 Internal server errors" "500 Service 5 unexpected error"'
    Postman 'http-500-s6' '"6 Internal server errors" "500 Service 6 unexpected error"'
    Shot 'http-500-server-log' 'docker compose logs --tail 40 threat-intelligence 2>&1 | Select-String -Pattern "request_id|RuntimeError|Traceback|GET /Mohammad-Nasrallah/diagnostics" | Select-Object -Last 14' '.' 18 175
    Remove-Item Env:ENABLE_FAULT_INJECTION
    docker compose up -d threat-intelligence audit-logging security-reports 2>&1 | Out-Null; Start-Sleep 15
    # 503: database held by an exclusive lock (Services 4 and 5).
    Postman 'http-503-database-locked' '--lock-database 40 "7 Database unavailable"'
    # 503: Service 6 source down with the database fallback disabled.
    $env:REPORT_DATABASE_FALLBACK = 'false'
    docker compose up -d security-reports 2>&1 | Out-Null; Start-Sleep 12
    docker compose stop threat-intelligence 2>&1 | Out-Null
    Postman 'http-503-s6-source-down' '"8 Report source unavailable"'
    Remove-Item Env:REPORT_DATABASE_FALLBACK
    docker compose up -d threat-intelligence security-reports 2>&1 | Out-Null; Start-Sleep 15
}
if ($Only -contains 'enhance') {
    # Rate limiting: default budget, then a reconfigured budget without rebuilding the image.
    docker compose restart security-reports 2>&1 | Out-Null; Start-Sleep 12
    Postman 'rl-01-report-budget-default' '"4 Rate limiting" 2>&1 | Select-Object -Last 44' 46
    $env:REPORT_RATE_LIMIT = '3/30'
    docker compose up -d security-reports 2>&1 | Out-Null; Start-Sleep 12
    Shot 'rl-02-configured-limit' ('docker compose exec security-reports printenv REPORT_RATE_LIMIT; ' +
        "$rootPy -m scripts.sprint2.run_postman ""4 Rate limiting"" 2>&1 | Select-Object -Last 34") '.' 38 150
    Remove-Item Env:REPORT_RATE_LIMIT
    docker compose up -d security-reports 2>&1 | Out-Null; Start-Sleep 12
    Shot 'rl-03-unit-tests' "$rootPy -m pytest services\audit_logging\tests services\security_reports\tests -k ""rate or limit or 429 or budget"" -v -p no:cacheprovider 2>&1 | Select-String -Pattern ""PASSED|FAILED|passed|failed""" '.' 30 170
    # Circuit breaker.
    docker compose restart security-reports 2>&1 | Out-Null; Start-Sleep 12
    Shot 'cb-01-closed-to-open' '.\scripts\sprint2\demo_circuit.ps1 -Phase open' '.' 24 175
    Shot 'cb-02-half-open-to-closed' '.\scripts\sprint2\demo_circuit.ps1 -Phase recover' '.' 24 175
    Shot 'cb-03-service-log' 'docker compose logs --tail 30 security-reports 2>&1 | Select-String "reports/threats|circuits" | Select-Object -Last 14' '.' 18 175
    Shot 'cb-04-unit-tests' "$rootPy -m pytest services\security_reports\tests -k ""breaker or circuit or 503 or fallback or half"" -v -p no:cacheprovider 2>&1 | Select-String -Pattern ""PASSED|FAILED|passed|failed""" '.' 26 175
    # Database indexing.
    Shot 'ix-01-benchmark' "$rootPy -m scripts.sprint2.index_benchmark" '.' 40 190
    Shot 'ix-02-query-plan-tests' "$rootPy -m pytest services\threat_intelligence\tests services\audit_logging\tests -k ""index or plan"" -v -p no:cacheprovider 2>&1 | Select-String -Pattern ""PASSED|FAILED|passed|failed""" '.' 16 175
}
if ($Only -contains 'git') {
    Shot 'git-01-tag-and-branches' 'git tag -n1 sprint1-final; git branch -a --list "*sprint*"; git log --oneline -1 sprint1-final' '.' 16 150
    Shot 'git-02-sprint2-history' 'git log --graph --format="%h %ad %an  %s" --date=short sprint1-final~3..HEAD' '.' 40 170
    Shot 'git-03-sprint2-diffstat' 'git diff --stat sprint1-final..HEAD -- app services scripts/sprint2 docker-compose.yml deploy | Select-Object -Last 40' '.' 44 150
}
Write-Host 'Capture complete.' -ForegroundColor Green
