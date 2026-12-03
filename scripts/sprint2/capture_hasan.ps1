# Capture every Sprint II evidence screenshot for Services 1-3 (Hasan Nasrallah).
# Each shot really runs its command in a new console window and captures the window afterwards.
#   .\scripts\sprint2\capture_hasan.ps1                 all groups
#   .\scripts\sprint2\capture_hasan.ps1 -Only docker    one group: build, test, docker, profile, http, enhance, git
#   .\scripts\sprint2\capture_hasan.ps1 -Resume         skip screenshots that already exist
# Needs: docker compose up -d --build identity assets incidents; docker compose --profile setup run --rm seed;
# and the private environment data\hasan-newman-private.environment.json (git-ignored).
param([string[]]$Only = @('build', 'test', 'docker', 'profile', 'http', 'enhance', 'git'), [switch]$Resume)
$ErrorActionPreference = 'Continue'
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..\..'))
$out = 'evidence\sprint2\screenshots\hasan'
$py = '..\..\.venv\Scripts\python.exe'
$rootPy = '.venv\Scripts\python.exe'
$services = @(
    @{ id = 'hs1'; dir = 'services\identity'; profile = 'users' },
    @{ id = 'hs2'; dir = 'services\asset_management'; profile = 'assets' },
    @{ id = 'hs3'; dir = 'services\incident_management'; profile = 'incidents' }
)
function Needed($names) { foreach ($n in $names) { if (-not $Resume -or -not (Test-Path "$out\$n.png")) { return $true } }; return $false }
function Shot($name, $command, $dir = '.', $lines = 46, $cols = 160) {
    if (-not (Needed @($name))) { Write-Host "[skip] $name"; return }
    Write-Host "[capture] $name"
    & .\scripts\sprint2\shoot.ps1 -Name $name -Command $command -WorkDir $dir -Lines $lines -Cols $cols -OutDir $out -FontHeight 13
}
function Postman($name, $arguments, $lines = 40) {
    # Defined in the window first so the typed command stays readable: the collection and environment never change.
    Shot $name ("$rootPy -m scripts.sprint2.run_postman --hide-logins ``" + "`n" +
        "  --collection postman/Hasan-Sprint2-Services-1-2-3.postman_collection.json --environment data/hasan-newman-private.environment.json ``" + "`n" +
        "  $arguments") '.' $lines 160
}
function Up {
    cmd /c "docker compose up -d identity assets incidents 2>&1" | Out-Null
    Start-Sleep 16
}

if ($Only -contains 'build') {
    foreach ($s in $services) {
        Shot "$($s.id)-01-make-help" 'make help' $s.dir 16 120
        Shot "$($s.id)-02-make-build" 'make build 2>&1 | Where-Object { $_ -notmatch ''could not migrate app data'' }' $s.dir 52
        Shot "$($s.id)-03-build-artifacts" ("Get-ChildItem target\dist -Recurse -Include *.whl,*.tar.gz | Format-Table Name, Length, LastWriteTime -AutoSize; " +
            "$py -m zipfile -l (Get-ChildItem target\dist -Recurse -Filter *.whl).FullName; " +
            "Get-ChildItem target\reports | Format-Table Name, Length -AutoSize") $s.dir 46
        # make clean deletes target/, so keep the generated reports the Word document reads its numbers from.
        if (Test-Path "$($s.dir)\target\reports") {
            New-Item -ItemType Directory -Force "evidence\sprint2\reports\$($s.profile)" | Out-Null
            Copy-Item "$($s.dir)\target\reports\pytest.xml", "$($s.dir)\target\reports\coverage.xml" "evidence\sprint2\reports\$($s.profile)"
        }
        Shot "$($s.id)-04-make-clean" 'make clean; Get-ChildItem -Name' $s.dir 18 150
    }
}
if ($Only -contains 'test') {
    foreach ($s in $services) {
        Shot "$($s.id)-05-pytest-verbose-top" "$py -m pytest -v 2>&1 | Select-Object -First 44" $s.dir 47
        Shot "$($s.id)-06-make-test" 'make test 2>&1 | Select-Object -Last 42' $s.dir 47
        Shot "$($s.id)-07-make-coverage" 'make coverage 2>&1 | Where-Object { $_ -notmatch ''Deprecat|from starlette|^\s*$'' }' $s.dir 30
    }
}
if ($Only -contains 'docker') {
    Shot 'hd-01-compose-build' 'cmd /c "docker compose build --progress plain identity 2>&1" | Select-Object -Last 38' '.' 44
    foreach ($s in $services) { Shot "$($s.id)-08-make-docker-build" 'cmd /c "make docker-build 2>&1" | Select-Object -Last 24' $s.dir 29 }
    Shot 'hd-02-images' 'docker images --filter "reference=team435l/*" --format "table {{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedSince}}"' '.' 10 130
    Shot 'hd-03-up-and-ps' 'cmd /c "docker compose up -d identity assets incidents 2>&1"; Start-Sleep 15; docker compose ps --format "table {{.Service}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"' '.' 16 150
    Shot 'hd-04-network' ('docker network ls --filter name=mohammad; docker network inspect mohammad-security-net --format "{{range .Containers}}{{.Name}}  {{.IPv4Address}}{{println}}{{end}}"; ' +
        'docker compose exec incidents python -c "import urllib.request as u; print(u.urlopen(''http://identity:8000/Hassan-Nasrallah/health'').read().decode())"') '.' 18 140
    Shot 'hd-05-volume' 'docker volume inspect mohammad-security-data; docker compose exec identity ls -la /srv/data' '.' 24 130
    Shot 'hd-06-ports' ('foreach ($p in 18000, 18002, 18003) { "GET http://127.0.0.1:$p/Hassan-Nasrallah/health -> " + (Invoke-WebRequest "http://127.0.0.1:$p/Hassan-Nasrallah/health" -UseBasicParsing).StatusCode }; ' +
        'docker compose port identity 8000; docker compose port assets 8002; docker compose port incidents 8003') '.' 14 140
    Shot 'hd-07-environment' 'docker compose exec identity printenv; docker image inspect team435l/identity:2.0.0 --format "Image Env: {{json .Config.Env}}"' '.' 26 150
    Shot 'hd-08-logs' 'docker compose logs --tail 6 identity assets incidents' '.' 24 150
    Shot 'hd-09-stop-restart' ('cmd /c "docker compose stop incidents 2>&1"; docker compose ps incidents -a --format "table {{.Service}}\t{{.Status}}"; ' +
        'cmd /c "docker compose start incidents 2>&1"; Start-Sleep 14; docker compose ps incidents --format "table {{.Service}}\t{{.Status}}\t{{.Ports}}"; ' +
        'cmd /c "docker compose restart identity 2>&1"; Start-Sleep 14; docker compose ps identity --format "table {{.Service}}\t{{.Status}}"') '.' 28 140
    Shot 'hd-10-persistence' ('$count = { docker compose exec assets python -c "import sqlite3; print(''asset rows on the volume:'', sqlite3.connect(''/srv/data/security.sqlite3'').execute(''SELECT COUNT(*) FROM assets'').fetchone()[0])" }; ' +
        '& $count; cmd /c "docker compose rm -sf assets 2>&1"; cmd /c "docker compose up -d assets 2>&1"; Start-Sleep 14; ' +
        'docker compose ps assets --format "table {{.Name}}\t{{.Status}}\t{{.CreatedAt}}"; & $count') '.' 22 150
    Shot 'hd-11-compose-config' 'cmd /c "docker compose config --no-interpolate 2>&1" | Select-String "^  identity:" -Context 0,22 | Select-Object -First 1' '.' 34 130
}
if ($Only -contains 'profile') {
    foreach ($s in $services) {
        Shot "$($s.id)-09-make-profile" 'make profile 2>&1 | Where-Object { $_ -notmatch ''Deprecat|from starlette'' }' $s.dir 10 170
        Shot "$($s.id)-10-cprofile-before" "Get-Content ..\..\evidence\sprint2\profiling\$($s.profile)\before\cprofile_tottime.txt -TotalCount 24" $s.dir 28 150
        Shot "$($s.id)-11-cprofile-after" "Get-Content ..\..\evidence\sprint2\profiling\$($s.profile)\after\cprofile_tottime.txt -TotalCount 24" $s.dir 28 150
        Shot "$($s.id)-14-compare" "$rootPy -m scripts.sprint2.compare_profiles $($s.profile)" '.' 20 150
    }
}
if ($Only -contains 'http') {
    $s1 = '"1 Service 1 status codes"'; $s2 = '"2 Service 2 status codes"'; $s3 = '"3 Service 3 status codes"'
    Postman 'hh-s1-201-200' "$s1 ""201 Register employee"" ""200 Retrieve user"""
    Postman 'hh-s1-400-invalid-registration' "$s1 ""400 Invalid registration"""
    Postman 'hh-s1-400-malformed-json' "$s1 ""400 Malformed JSON body"""
    Postman 'hh-s1-401-wrong-password' "$s1 ""401 Wrong password"""
    Postman 'hh-s1-401-no-token' "$s1 ""401 Missing bearer token"""
    Postman 'hh-s1-403' "$s1 ""403 Employee lists users"""
    Postman 'hh-s1-404' "$s1 ""404 User does not exist"""
    Postman 'hh-s1-409' "$s1 ""409 Duplicate username"""
    Postman 'hh-s2-201-200' "$s2 ""201 Create asset"" ""200 Asset history""" 44
    Postman 'hh-s2-400' "$s2 ""400 Invalid IP address"""
    Postman 'hh-s2-401-403' "$s2 ""401 Missing bearer token"" ""403 Analyst creates an asset""" 44
    Postman 'hh-s2-404' "$s2 ""404 Asset does not exist"""
    Postman 'hh-s2-409' "$s2 ""Login setup: incident on the asset"" ""409 Delete an asset with incidents"""
    Postman 'hh-s3-201-200' "$s3 ""201 Report incident"" ""200 Retrieve incident""" 44
    Postman 'hh-s3-400' "$s3 ""400 Invalid severity"""
    Postman 'hh-s3-401-403' "$s3 ""401 Missing bearer token"" ""403 Employee reports as someone else""" 44
    Postman 'hh-s3-404' "$s3 ""404 Incident does not exist"""
    Postman 'hh-s3-409' "$s3 ""201 Report incident"" ""409 Skip a lifecycle step""" 44
    if (Needed @('hh-500-s1', 'hh-500-s2', 'hh-500-s3', 'hh-500-server-log')) {
        # 500: fault injection is opt-in, so the three services are recreated with it enabled.
        $env:ENABLE_FAULT_INJECTION = 'true'; Up
        Postman 'hh-500-s1' '"7 Internal server errors" "500 Service 1 unexpected error"'
        Postman 'hh-500-s2' '"7 Internal server errors" "500 Service 2 unexpected error"'
        Postman 'hh-500-s3' '"7 Internal server errors" "500 Service 3 unexpected error"'
        Shot 'hh-500-server-log' 'cmd /c "docker compose logs --tail 400 identity 2>&1" | Select-String -Pattern "request_id=|RuntimeError: |diagnostics/fault" | Select-Object -Last 6' '.' 22 150
        Remove-Item Env:ENABLE_FAULT_INJECTION; Up
    }
    Postman 'hh-503-s1-database-locked' '--lock-database 15 --lock-container identity "8 Database unavailable" "503 Service 1 registration while the database is locked"' 40
    Postman 'hh-503-s2-database-locked' '--lock-database 15 --lock-container identity "8 Database unavailable" "503 Service 2 create while the database is locked"' 40
    Postman 'hh-503-s3-database-locked' '--lock-database 15 --lock-container identity "8 Database unavailable" "503 Service 3 report while the database is locked"' 40
}
if ($Only -contains 'enhance') {
    # Enhancement 1: multi-factor authentication (Service 1).
    Postman 'mfa-01-enroll-activate' '"4a MFA enrollment"' 46
    Postman 'mfa-02-login-refused' '"4b MFA login" "Login setup: admin creates mfa.admin" "Login setup: mfa.admin signs in with the password" "Login setup: enroll mfa.admin" "Login setup: activate MFA" "401 Sign in without a code" "401 Sign in with a wrong code"' 46
    Postman 'mfa-03-login-and-replay' '"4b MFA login" "Login setup: admin creates mfa.admin" "Login setup: mfa.admin signs in with the password" "Login setup: enroll mfa.admin" "Login setup: activate MFA" "200 Sign in with the right code (token masked)" "401 Replay the same code"' 46
    $setup = '"Login setup: admin creates mfa.admin" "Login setup: mfa.admin signs in with the password" "Login setup: enroll mfa.admin" "Login setup: activate MFA" "Login setup: create a user to manage"'
    Postman 'mfa-04-step-up-role' "`"4c MFA step-up`" $setup `"401 Change role without X-MFA-Code`" `"200 Change role with X-MFA-Code`"" 46
    Postman 'mfa-05-step-up-delete' "`"4c MFA step-up`" $setup `"401 Delete user without X-MFA-Code`" `"200 Delete user with X-MFA-Code`"" 46
    if (Needed @('mfa-06-required-role')) {
        $env:MFA_REQUIRED_ROLES = 'admin'; Up
        Postman 'mfa-06-required-role' '"4d MFA required role"' 46
        Remove-Item Env:MFA_REQUIRED_ROLES; Up
    }
    Shot 'mfa-07-audit-log' ('docker compose exec identity python -c "import sqlite3; [print(*r, sep='' | '') for r in sqlite3.connect(''/srv/data/security.sqlite3'').execute(''SELECT id,user_id,action,description,severity,created_at FROM audit_logs WHERE action LIKE char(37)||?||char(37) OR description LIKE char(37)||?||char(37) ORDER BY id DESC LIMIT 16'', (''MFA'',''factor''))]"') '.' 26 150
    Shot 'mfa-08-unit-tests' "$rootPy -m pytest services\identity\tests -k ""totp or code or enroll or factor or step or mfa or provisioning or drift or sensitive"" -v -p no:cacheprovider 2>&1 | Select-String -Pattern ""PASSED|FAILED|passed|failed""" '.' 30 160
    # Enhancement 2: health and readiness checks (Services 1-3).
    if (Needed @('ready-01-all-pass')) {
        # Let Joseph's notification service and the worker deliver what earlier demonstrations queued, then stop them.
        cmd /c "docker compose up -d --build notifications worker 2>&1" | Out-Null; Start-Sleep 45
        Postman 'ready-01-all-pass' '"5 Readiness"' 46
        cmd /c "docker compose stop notifications worker mock-provider 2>&1" | Out-Null
    }
    Postman 'ready-02-not-ready' '--lock-database 15 --lock-container identity "8b Not ready"' 46
    if (Needed @('ready-03-degraded')) {
        # The notification service and worker are not running, so assigned incidents stay pending.
        $env:READINESS_OUTBOX_MAX_AGE_SECONDS = '10'; Up
        Postman 'ready-03-degraded' '"5b Readiness degraded"' 34
        Remove-Item Env:READINESS_OUTBOX_MAX_AGE_SECONDS; Up
    }
    Shot 'ready-04-docker-health' '.\scripts\sprint2\demo_readiness.ps1' '.' 30 130
    Shot 'ready-05-unit-tests' "$rootPy -m pytest services\identity\tests services\asset_management\tests services\incident_management\tests -k ""ready or degrade"" -v -p no:cacheprovider --import-mode=importlib 2>&1 | Select-String -Pattern ""PASSED|FAILED|passed|failed""" '.' 16 160
    # Enhancement 3: saved investigations (Service 3).
    Postman 'fav-01-save-and-list' '"6a Favorites save and list"' 48
    Postman 'fav-02-rules' '"6b Favorites rules"' 52
    Postman 'fav-03-ownership' '"6c Favorites ownership"' 50
    Shot 'fav-04-unit-tests' "$rootPy -m pytest services\incident_management\tests -k ""save or saving or favorite or own or item_type"" -v -p no:cacheprovider 2>&1 | Select-String -Pattern ""PASSED|FAILED|passed|failed""" '.' 20 160
}
if ($Only -contains 'git') {
    Shot 'hgit-01-branch-and-history' 'git branch --show-current; git log --format="%h %ad %an  %s" --date=short sprint2..HEAD; git log --author=hasan --format="%h %ad %s" --date=short -12' '.' 30 150
}
Write-Host 'Capture complete.'
