# Generates the monochrome Neumorphic Setup wizard artwork and product icon.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$assets = Join-Path $PSScriptRoot 'assets'
New-Item -ItemType Directory -Force -Path $assets | Out-Null

function New-Canvas([int]$w, [int]$h, [System.Drawing.Color]$color) {
    $bmp = New-Object System.Drawing.Bitmap($w, $h, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $g.Clear($color)
    return @{ Bitmap = $bmp; Graphics = $g }
}

function New-RoundedPath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function Draw-Surface($graphics, [float]$x, [float]$y, [float]$w, [float]$h, [float]$r,
    [System.Drawing.Color]$fill, [System.Drawing.Color]$ambient, [System.Drawing.Color]$highlight) {
    # Ambient shadow: two offset dark rounded rectangles.
    $shadow = New-RoundedPath ($x + 3) ($y + 4) $w $h $r
    $shadowBrush = New-Object System.Drawing.SolidBrush($ambient)
    $graphics.FillPath($shadowBrush, $shadow)
    $shadow.Dispose(); $shadowBrush.Dispose()
    # Raised plate.
    $plate = New-RoundedPath $x $y $w $h $r
    $plateBrush = New-Object System.Drawing.SolidBrush($fill)
    $graphics.FillPath($plateBrush, $plate)
    # Inner top highlight (one-pixel soft line).
    $pen = New-Object System.Drawing.Pen($highlight, 1)
    $graphics.DrawPath($pen, $plate)
    $plate.Dispose(); $plateBrush.Dispose(); $pen.Dispose()
}

function Save-Png($bitmap, [string]$path) {
    $bitmap.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
}

# ---- Wizard large image: 164 x 314 --------------------------------------
$large = New-Canvas 164 314 ([System.Drawing.Color]::FromArgb(11, 11, 12))
$g = $large.Graphics
# ambient depth plates
Draw-Surface $g 14 74 136 154 20 ([System.Drawing.Color]::FromArgb(23, 23, 25)) `
    ([System.Drawing.Color]::FromArgb(4, 4, 5)) ([System.Drawing.Color]::FromArgb(46, 46, 49))
Draw-Surface $g 28 92 108 96 16 ([System.Drawing.Color]::FromArgb(15, 15, 17)) `
    ([System.Drawing.Color]::FromArgb(0, 0, 0)) ([System.Drawing.Color]::FromArgb(38, 38, 41))
# subtle horizontal internal-light lines
$linePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(50, 50, 53), 1)
$g.DrawLine($linePen, 44, 132, 120, 132)
$g.DrawLine($linePen, 44, 148, 120, 148)
$linePen.Dispose()
# monogram
$font = New-Object System.Drawing.Font('Segoe UI', 40, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
$brush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(238, 238, 236))
$format = New-Object System.Drawing.StringFormat
$format.Alignment = [System.Drawing.StringAlignment]::Center
$format.LineAlignment = [System.Drawing.StringAlignment]::Center
$g.DrawString('ZX', $font, $brush, (New-Object System.Drawing.RectangleF(0, 96, 164, 90)), $format)
# labels
$small = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
$wide = New-Object System.Drawing.Font('Segoe UI', 7, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
$muted = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(120, 120, 123))
$g.DrawString('ZX ENGINE', $wide, $muted, (New-Object System.Drawing.RectangleF(0, 236, 164, 16)), $format)
$g.DrawString('LOCAL-FIRST', $small, $muted, (New-Object System.Drawing.RectangleF(0, 252, 164, 16)), $format)
$versionFont = New-Object System.Drawing.Font('Consolas', 8, [System.Drawing.FontStyle]::Regular, [System.Drawing.GraphicsUnit]::Pixel)
$g.DrawString('1.2.3', $versionFont, $muted, (New-Object System.Drawing.RectangleF(0, 272, 164, 14)), $format)
$large.Bitmap.Save((Join-Path $assets 'wizard-large.bmp'), [System.Drawing.Imaging.ImageFormat]::Bmp)
$g.Dispose(); $large.Bitmap.Dispose()

# ---- Wizard small image: 55 x 55 ---------------------------------------
$smallCanvas = New-Canvas 55 55 ([System.Drawing.Color]::FromArgb(11, 11, 12))
$sg = $smallCanvas.Graphics
Draw-Surface $sg 5 5 45 45 12 ([System.Drawing.Color]::FromArgb(24, 24, 26)) `
    ([System.Drawing.Color]::FromArgb(0, 0, 0)) ([System.Drawing.Color]::FromArgb(52, 52, 55))
$smallFont = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
$smallBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(235, 235, 233))
$sf = New-Object System.Drawing.StringFormat
$sf.Alignment = [System.Drawing.StringAlignment]::Center
$sf.LineAlignment = [System.Drawing.StringAlignment]::Center
$sg.DrawString('ZX', $smallFont, $smallBrush, (New-Object System.Drawing.RectangleF(5, 5, 45, 45)), $sf)
$smallCanvas.Bitmap.Save((Join-Path $assets 'wizard-small.bmp'), [System.Drawing.Imaging.ImageFormat]::Bmp)
$sg.Dispose(); $smallCanvas.Bitmap.Dispose()

# ---- Product icon -------------------------------------------------------
$iconCanvas = New-Canvas 64 64 ([System.Drawing.Color]::Transparent)
$ig = $iconCanvas.Graphics
$ig.Clear([System.Drawing.Color]::Transparent)
Draw-Surface $ig 4 4 56 56 14 ([System.Drawing.Color]::FromArgb(22, 22, 24)) `
    ([System.Drawing.Color]::FromArgb(0, 0, 0)) ([System.Drawing.Color]::FromArgb(66, 66, 69))
$iconFont = New-Object System.Drawing.Font('Segoe UI', 19, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
$iconBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(240, 240, 238))
$if = New-Object System.Drawing.StringFormat
$if.Alignment = [System.Drawing.StringAlignment]::Center
$if.LineAlignment = [System.Drawing.StringAlignment]::Center
$ig.DrawString('ZX', $iconFont, $iconBrush, (New-Object System.Drawing.RectangleF(4, 4, 56, 56)), $if)
$hicon = $iconCanvas.Bitmap.GetHicon()
$icon = [System.Drawing.Icon]::FromHandle($hicon)
$iconStream = [System.IO.File]::Create((Join-Path $assets 'zx.ico'))
$icon.Save($iconStream)
$iconStream.Dispose(); $icon.Dispose()
$ig.Dispose(); $iconCanvas.Bitmap.Dispose()

Write-Output "Setup assets generated in $assets"
