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
    [int]$FontHeight = 0,  # pixels; 0 keeps the console's own font (smaller fits more lines on a short screen)
    [string]$OutDir = 'evidence\sprint2\screenshots'
)
$ErrorActionPreference = 'Stop'
$repo = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$work = Resolve-Path (Join-Path $repo $WorkDir)
$title = "SPRINT2-$Name"
$marker = Join-Path $env:TEMP "$title.done"
Remove-Item $marker -ErrorAction SilentlyContinue
$out = Join-Path $repo (Join-Path $OutDir "$Name.png")

$font = if ($FontHeight -gt 0) { @"
Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class ShootFont {
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] public struct Info { public uint Size; public uint Index; public short X; public short Y; public int Family; public int Weight; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Face; }
[DllImport("kernel32.dll")] static extern IntPtr GetStdHandle(int handle);
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool SetCurrentConsoleFontEx(IntPtr handle, bool maximum, ref Info info);
public static void Set(short height) { var info = new Info(); info.Size = (uint)Marshal.SizeOf(info); info.Y = height; info.Family = 54; info.Weight = 400; info.Face = "Consolas"; SetCurrentConsoleFontEx(GetStdHandle(-11), false, ref info); } }'
[ShootFont]::Set($FontHeight)
"@ } else { '' }

$inner = @"
$font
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
