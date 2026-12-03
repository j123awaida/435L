# Docker health follows readiness (Hasan Nasrallah, Sprint II): healthy -> unhealthy -> healthy.
#   .\scripts\sprint2\demo_readiness.ps1
# A lock is held on the shared database for 75 s. The health check probes /ready every 10 s and marks a
# container unhealthy after 3 consecutive failures; it recovers on the first successful probe.
$format = 'table {{.Service}}\t{{.Status}}'
function Show-Health($label) {
    "--- $label ($(Get-Date -Format HH:mm:ss))"
    docker compose ps identity assets incidents --format $format
}
Show-Health 'before: database available'
$locker = Start-Process docker -ArgumentList 'compose exec -T identity python - 75' -PassThru -WindowStyle Hidden `
    -RedirectStandardInput 'scripts\sprint2\hold_database_lock.py'
Start-Sleep 58
Show-Health 'database locked for about 58 s'
$locker.WaitForExit()
Start-Sleep 22
Show-Health 'after: lock released'
