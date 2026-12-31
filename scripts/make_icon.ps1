# Generates the Prosvet application icon (rounded gradient square + bolt).
# Outputs:
#   assets\prosvet.ico     - multi-size ICO (PNG-compressed entries) for the exe resource / installer
#   assets\icon-128.png    - embedded into the binary for the runtime window icon
#   assets\icon-256.png    - preview / docs
#   assets\icon-64.png, assets\icon-32.png - preview
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File prosvet\scripts\make_icon.ps1
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

$root = Split-Path $PSScriptRoot -Parent
$assets = Join-Path $root "assets"
New-Item -ItemType Directory -Force -Path $assets | Out-Null

function New-RoundedRectPath([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2.0
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function New-IconBitmap([int]$size) {
    $ss = 4
    # NB: do not call this $W — PowerShell variables are case-insensitive and $w
    # (square width) below would overwrite it and crop the downscale source.
    $side = $size * $ss
    $bmp = New-Object System.Drawing.Bitmap $side, $side, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $k = [single]($side / 256.0)
    # Rounded square body: 9.4% padding on every side so the icon never looks
    # clipped against the taskbar / sidebar edges at small sizes.
    $x0 = [single](24.0 * $k); $y0 = [single](24.0 * $k)
    $w = [single](208.0 * $k); $h = [single](208.0 * $k); $r = [single](48.0 * $k)
    $path = New-RoundedRectPath $x0 $y0 $w $h $r
    $rect = New-Object System.Drawing.RectangleF $x0, $y0, $w, $h
    $c1 = [System.Drawing.Color]::FromArgb(255, 0x6F, 0x8C, 0xFF)
    $c2 = [System.Drawing.Color]::FromArgb(255, 0x33, 0xD1, 0xBF)
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, $c1, $c2, ([single]55.0)
    $g.FillPath($brush, $path)

    # Soft top-to-bottom gloss (full height, so the gradient never tiles/seams)
    $glossRect = New-Object System.Drawing.RectangleF $x0, $y0, $w, $h
    $gcol1 = [System.Drawing.Color]::FromArgb(48, 255, 255, 255)
    $gcol2 = [System.Drawing.Color]::FromArgb(0, 255, 255, 255)
    $gb = New-Object System.Drawing.Drawing2D.LinearGradientBrush $glossRect, $gcol1, $gcol2, ([single]90.0)
    $gb.WrapMode = [System.Drawing.Drawing2D.WrapMode]::TileFlipXY
    $g.FillPath($gb, $path)

    # Crisp inner border
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(48, 255, 255, 255)), ([single](2.0 * $k))
    $g.DrawPath($pen, $path)

    # White bolt (same silhouette as IconKind::Bolt on a 24-grid)
    $pts = @(
        @(13.2, 2.0), @(4.6, 13.6), @(10.7, 13.6), @(9.8, 22.4), @(18.4, 10.4), @(12.3, 10.4)
    )
    $scale = [single](8.5 * $k)
    $cx = [single]($side * 0.5); $cy = [single]($side * 0.5)
    $poly = New-Object System.Collections.Generic.List[System.Drawing.PointF]
    $spoly = New-Object System.Collections.Generic.List[System.Drawing.PointF]
    foreach ($pt in $pts) {
        $px = [single]($cx + ($pt[0] - 11.5) * $scale)
        $py = [single]($cy + ($pt[1] - 12.2) * $scale)
        $poly.Add([System.Drawing.PointF]::new($px, $py))
        $spoly.Add([System.Drawing.PointF]::new($px, [single]($py + 2.4 * $k)))
    }
    $shadow = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(34, 12, 22, 52))
    $g.FillPolygon($shadow, $spoly.ToArray())
    $white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 255, 255, 255))
    $g.FillPolygon($white, $poly.ToArray())

    $shadow.Dispose(); $white.Dispose(); $pen.Dispose(); $gb.Dispose(); $brush.Dispose(); $path.Dispose(); $g.Dispose()

    if ($size -eq $side) { return $bmp }
    $out = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g2 = [System.Drawing.Graphics]::FromImage($out)
    $g2.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g2.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g2.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g2.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $attr = New-Object System.Drawing.Imaging.ImageAttributes
    $attr.SetWrapMode([System.Drawing.Drawing2D.WrapMode]::TileFlipXY)
    $dst = New-Object System.Drawing.Rectangle 0, 0, $size, $size
    $g2.DrawImage($bmp, $dst, 0, 0, $side, $side, [System.Drawing.GraphicsUnit]::Pixel, $attr)
    $attr.Dispose(); $g2.Dispose(); $bmp.Dispose()
    return $out
}

function Get-PngBytes([System.Drawing.Bitmap]$bmp) {
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()
    $ms.Dispose()
    return ,$bytes
}

$sizes = @(16, 20, 24, 32, 40, 48, 64, 128, 256)
$pngs = @{}
foreach ($s in $sizes) {
    $bmp = New-IconBitmap $s
    [byte[]]$pngs[$s] = Get-PngBytes $bmp
    if ($s -in @(32, 64, 128, 256)) {
        $bmp.Save((Join-Path $assets ("icon-{0}.png" -f $s)), [System.Drawing.Imaging.ImageFormat]::Png)
    }
    $bmp.Dispose()
}

$icoPath = Join-Path $assets "prosvet.ico"
$fs = [System.IO.File]::Create($icoPath)
$bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([UInt16]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
foreach ($s in $sizes) {
    $data = [byte[]]$pngs[$s]
    $dim = if ($s -ge 256) { 0 } else { $s }
    $bw.Write([byte]$dim)
    $bw.Write([byte]$dim)
    $bw.Write([byte]0)
    $bw.Write([byte]0)
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]32)
    $bw.Write([UInt32]$data.Length)
    $bw.Write([UInt32]$offset)
    $offset += $data.Length
}
foreach ($s in $sizes) { $bw.Write([byte[]]$pngs[$s]) }
$bw.Flush(); $bw.Dispose(); $fs.Dispose()

Write-Host ("OK: {0} ({1} bytes), previews icon-32/64/128/256.png" -f $icoPath, (Get-Item $icoPath).Length)
