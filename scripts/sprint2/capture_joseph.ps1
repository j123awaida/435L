# Capture actual generated outputs in visible PowerShell windows on Windows.
# The Mac submission uses unedited browser screenshots of these same generated files.
# Run the real build/profile/Docker/Newman collectors first; no output is invented here.
param([switch]$Resume)
$ErrorActionPreference = 'Stop'
$repo = Resolve-Path (Join-Path $PSScriptRoot '..\..')
Set-Location $repo
$python = Join-Path $repo '.venv\Scripts\python.exe'
& $python -m scripts.sprint2.evidence_joseph
if ($LASTEXITCODE -ne 0) { throw 'Evidence views could not be generated.' }
$jobs = Get-Content 'evidence\sprint2\joseph\capture-jobs.json' -Raw | ConvertFrom-Json
foreach ($job in $jobs) {
    $out = Join-Path $repo $job.file
    if ($Resume -and (Test-Path $out)) { continue }
    $view = ('evidence/sprint2/joseph/views/' + $job.id + '.txt').Replace('/', '\')
    & (Join-Path $PSScriptRoot 'shoot.ps1') -Name $job.id -Command "Get-Content -LiteralPath '$view'" -Lines 46 -OutDir 'evidence\sprint2\screenshots\joseph'
}
