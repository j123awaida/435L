# Fill in the report's automatic table of contents with Word and export a PDF copy for review.
#   .\scripts\sprint2\refresh_report.ps1
param([string]$Report = 'docs\sprint2\Hassan Nasrallah-Mohammad Nasrallah-Joseph Awaida-Sprint2.docx')
$ErrorActionPreference = 'Stop'
$path = (Resolve-Path $Report).Path
$pdf = [IO.Path]::ChangeExtension($path, '.pdf')
$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0
try {
    $document = $word.Documents.Open($path, $false, $false, $false)
    foreach ($toc in $document.TablesOfContents) { $toc.Update() }
    $document.Repaginate()
    foreach ($toc in $document.TablesOfContents) { $toc.UpdatePageNumbers() }
    $document.Save()
    $document.ExportAsFixedFormat($pdf, 17)
    "Updated $($document.TablesOfContents.Count) table of contents; $($document.ComputeStatistics(2)) pages; PDF: $pdf"
    $document.Close($false)
} finally {
    $word.Quit()
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($word)
}
