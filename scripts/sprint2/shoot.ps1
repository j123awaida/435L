# Run a command in a fresh PowerShell console window and capture that window (Sprint II evidence).
#
#   .\scripts\sprint2\shoot.ps1 -Name s4-make-build -WorkDir services\threat_intelligence -Command "make build"
#
# The command really executes in the visible window; the PNG is a capture of that window after the
# command finishes (unedited). Output: evidence\sprint2\screenshots\<Name>.png
param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][string]$Command,
    [string]$WorkDir = '.',
    [int]$Cols = 160,
    [int]$Lines = 46,
    [int]$TimeoutSec = 900,
    [string]$OutDir = 'evidence\sprint2\screenshots'
)
$ErrorActionPreference = 'Stop'
$repo = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$work = Resolve-Path (Join-Path $repo $WorkDir)
$title = "SPRINT2-$Name"
$marker = Join-Path $env:TEMP "$title.done"
Remove-Item $marker -ErrorAction SilentlyContinue
$out = Join-Path $repo (Join-Path $OutDir "$Name.png")

$inner = @"
`$host.UI.RawUI.WindowTitle = '$title'
`$ui = `$host.UI.RawUI
`$buffer = `$ui.BufferSize; `$buffer.Width = $Cols; `$buffer.Height = 9999; `$ui.BufferSize = `$buffer
`$size = `$ui.WindowSize; `$size.Width = $Cols; `$size.Height = $Lines; `$ui.WindowSize = `$size
`$env:PYTHONWARNINGS = 'ignore'
Set-Location -LiteralPath '$work'
Write-Host ('PS ' + (Get-Location).Path + '> ') -NoNewline -ForegroundColor Yellow
Write-Host @'
$Command
'@ -ForegroundColor White
$Command
`$host.UI.RawUI.WindowTitle = '$title'   # tools such as npm may rename the console while running
New-Item -ItemType File -Path '$marker' -Force | Out-Null
"@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
$process = Start-Process conhost.exe -ArgumentList "powershell.exe -NoExit -NoLogo -NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded" -PassThru

$deadline = (Get-Date).AddSeconds($TimeoutSec)
while (-not (Test-Path $marker)) {
    if ((Get-Date) -gt $deadline) { throw "Timed out waiting for '$Command'" }
    Start-Sleep -Milliseconds 500
}
Start-Sleep -Milliseconds 700
& (Join-Path $PSScriptRoot 'capture_window.ps1') -TitleLike $title -Out $out -DelayMs 900
Get-Process | Where-Object { $_.MainWindowTitle -eq $title } | Stop-Process -Force -ErrorAction SilentlyContinue
Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
Remove-Item $marker -ErrorAction SilentlyContinue
