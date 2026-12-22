# 生成真实测试文件（TXT / PDF / DOCX / PNG / JPG / 模拟 DWG / 20MB 大文件）
# 输出目录：testdata，并生成 manifest.json（含 SHA-256）
# 用法：powershell -ExecutionPolicy Bypass -File scripts\generate-test-files.ps1

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $repoRoot "testdata"
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }

function Sha256([string]$path) {
    return (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLowerInvariant()
}

$manifest = @()

# ---------- 1. TXT ----------
$txt = Join-Path $outDir "security-notes.txt"
$content = @"
独立文件安全服务 Demo 测试文本
================================
生成时间：$(Get-Date -Format "yyyy-MM-dd HH:mm:ss")

本文件用于验证：
1. 服务端使用 AES-256-GCM 加密文件；
2. 每个文件使用独立 DEK；
3. 下载时由租户 KEK 解包 DEK 并解密；
4. 解密后 SHA-256 与原文完全一致。
"@
[IO.File]::WriteAllText($txt, $content, (New-Object Text.UTF8Encoding($false)))
$manifest += [pscustomobject]@{ name = "security-notes.txt"; type = "TXT"; path = $txt }

# ---------- 2. PDF（最小合法 PDF，ASCII 内容） ----------
$pdfPath = Join-Path $outDir "design-spec.pdf"
$objects = @(
    "<</Type/Catalog/Pages 2 0 R>>",
    "<</Type/Pages/Kids[3 0 R]/Count 1>>",
    "<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Resources<</Font<</F1 4 0 R>>>>/Contents 5 0 R>>",
    "<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"
)
$stream = "BT /F1 20 Tf 72 760 Td (PLM File Security Demo PDF) Tj ET`nBT /F1 12 Tf 72 730 Td (AES-256-GCM / per-file DEK / OpenBao Transit KEK) Tj ET"
$objects += "<</Length $($stream.Length)>>`nstream`n$stream`nendstream"

$sb = New-Object System.Text.StringBuilder
[void]$sb.Append("%PDF-1.4`n")
$offsets = @()
for ($i = 0; $i -lt $objects.Count; $i++) {
    $offsets += $sb.Length
    [void]$sb.Append("$($i + 1) 0 obj`n$($objects[$i])`nendobj`n")
}
$xrefPos = $sb.Length
[void]$sb.Append("xref`n0 $($objects.Count + 1)`n")
[void]$sb.Append("0000000000 65535 f `n")
foreach ($off in $offsets) { [void]$sb.Append(("{0:D10} 00000 n `n" -f $off)) }
[void]$sb.Append("trailer`n<</Size $($objects.Count + 1)/Root 1 0 R>>`nstartxref`n$xrefPos`n%%EOF")
[IO.File]::WriteAllText($pdfPath, $sb.ToString(), [Text.Encoding]::ASCII)
$manifest += [pscustomobject]@{ name = "design-spec.pdf"; type = "PDF"; path = $pdfPath }

# ---------- 3. DOCX（合法 OOXML 包） ----------
$docxPath = Join-Path $outDir "requirement.docx"
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($docxPath, [System.IO.Compression.ZipArchiveMode]::Create)
function Add-ZipText($archive, $entryName, $text) {
    $entry = $archive.CreateEntry($entryName)
    $s = $entry.Open()
    $bytes = [Text.Encoding]::UTF8.GetBytes($text)
    $s.Write($bytes, 0, $bytes.Length)
    $s.Dispose()
}
Add-ZipText $zip "[Content_Types].xml" '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
Add-ZipText $zip "_rels/.rels" '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
Add-ZipText $zip "word/document.xml" '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>PLM File Security Demo DOCX</w:t></w:r></w:p><w:p><w:r><w:t>Encrypted with AES-256-GCM and a per-file DEK.</w:t></w:r></w:p><w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr></w:body></w:document>'
$zip.Dispose()
$manifest += [pscustomobject]@{ name = "requirement.docx"; type = "DOCX"; path = $docxPath }

# ---------- 4. PNG / JPG ----------
Add-Type -AssemblyName System.Drawing
function New-Image([string]$path, [string]$title, $format) {
    $bmp = New-Object System.Drawing.Bitmap 1200, 800
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::FromArgb(245, 245, 247))
    $brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(0, 113, 227))
    $g.FillRectangle($brush, 0, 0, 1200, 96)
    $white = [System.Drawing.Brushes]::White
    $font = New-Object System.Drawing.Font "Arial", 30, ([System.Drawing.FontStyle]::Bold)
    $g.DrawString($title, $font, $white, 40, 28)
    $dark = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(29, 29, 31))
    $f2 = New-Object System.Drawing.Font "Arial", 18
    $g.DrawString("AES-256-GCM / TRD1 container", $f2, $dark, 60, 180)
    $g.DrawString("Generated at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')", $f2, $dark, 60, 220)
    for ($i = 0; $i -lt 8; $i++) {
        $b = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(40 + $i * 20, 120, 200))
        $g.FillEllipse($b, (80 + $i * 120), 340, 90, 90)
    }
    $bmp.Save($path, $format)
    $g.Dispose()
    $bmp.Dispose()
}
$pngPath = Join-Path $outDir "site-photo.png"
New-Image -path $pngPath -title "SITE PHOTO (PNG)" -format ([System.Drawing.Imaging.ImageFormat]::Png)
$manifest += [pscustomobject]@{ name = "site-photo.png"; type = "PNG"; path = $pngPath }

$jpgPath = Join-Path $outDir "scan-image.jpg"
New-Image -path $jpgPath -title "SCANNED DRAWING (JPG)" -format ([System.Drawing.Imaging.ImageFormat]::Jpeg)
$manifest += [pscustomobject]@{ name = "scan-image.jpg"; type = "JPG"; path = $jpgPath }

# ---------- 5. 模拟 DWG（本机无 AutoCAD 样本，使用 AC1032 文件头 + 随机二进制） ----------
$dwgPath = Join-Path $outDir "drawing-simulated.dwg"
$rnd = New-Object byte[] (256 * 1024)
(New-Object Random(20261221)).NextBytes($rnd)
[IO.File]::WriteAllBytes($dwgPath, [Text.Encoding]::ASCII.GetBytes("AC1032") + $rnd)
$manifest += [pscustomobject]@{ name = "drawing-simulated.dwg"; type = "DWG(模拟)"; path = $dwgPath }

# ---------- 6. 20MB 大文件（验证分块加密） ----------
$bigPath = Join-Path $outDir "large-20mb.bin"
$size = 20 * 1024 * 1024
$bytes = New-Object byte[] $size
(New-Object Random(42)).NextBytes($bytes)
[IO.File]::WriteAllBytes($bigPath, $bytes)
$manifest += [pscustomobject]@{ name = "large-20mb.bin"; type = "BIN 20MB"; path = $bigPath }

# ---------- 7. manifest ----------
$rows = foreach ($m in $manifest) {
    [pscustomobject]@{
        name = $m.name
        type = $m.type
        size = (Get-Item $m.path).Length
        sha256 = Sha256 $m.path
    }
}
$manifestPath = Join-Path $outDir "manifest.json"
$rows | ConvertTo-Json -Depth 3 | Set-Content -Path $manifestPath -Encoding UTF8

Write-Host "[测试数据] 已生成："
$rows | Format-Table -AutoSize
Write-Host "[测试数据] manifest: $manifestPath"
