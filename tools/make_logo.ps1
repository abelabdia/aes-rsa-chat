# Builds every logo the app needs from the source logo (assets\my logo.png):
#   assets\logo.png (512) and assets\logo_<n>.png  -> Windows notifications / tray / .ico
#   Android extension res\drawable-nodpi\aes_logo.png -> image inside Android notifications
#   Android extension res\drawable-<dpi>\ic_stat_aes.png -> white status-bar silhouette
# The source is padded to a square (transparent) and kept centered.
#   powershell -ExecutionPolicy Bypass -File tools\make_logo.ps1
# Then: python tools\make_ico.py  (packs the PNGs into assets\logo.ico)
param(
    [string]$Source = (Join-Path (Split-Path $PSScriptRoot) "assets\my logo.png"),
    [string]$Out = (Join-Path (Split-Path $PSScriptRoot) "assets"),
    [string]$AndroidRes = (Join-Path (Split-Path $PSScriptRoot) "extensions\flet_bg\src\flutter\flet_bg\android\src\main\res")
)
Add-Type -AssemblyName System.Drawing
if (-not (Test-Path -LiteralPath $Source)) { throw "source logo not found: $Source" }
$src = [System.Drawing.Bitmap]::FromFile((Resolve-Path -LiteralPath $Source).Path)

# Square crop box around the whole image with a 4 % margin.
$side = [single]([Math]::Max($src.Width, $src.Height) * 1.04)
$crop = New-Object System.Drawing.RectangleF ([single](($src.Width - $side) / 2)), ([single](($src.Height - $side) / 2)), $side, $side

function Save-Scaled([int]$size, [string]$path, [bool]$white = $false, [single]$fill = 1.0) {
    # $fill < 1 shrinks the logo inside the canvas (extra transparent margin).
    $side2 = $side / $fill
    $crop = New-Object System.Drawing.RectangleF ([single](($src.Width - $side2) / 2)), ([single](($src.Height - $side2) / 2)), $side2, $side2
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)
    $attr = New-Object System.Drawing.Imaging.ImageAttributes
    $attr.SetWrapMode([System.Drawing.Drawing2D.WrapMode]::Clamp, [System.Drawing.Color]::Transparent)
    if ($white) {   # keep the shape (alpha), paint it white: Android tints status-bar icons
        $m = New-Object System.Drawing.Imaging.ColorMatrix
        $m.Matrix00 = 0; $m.Matrix11 = 0; $m.Matrix22 = 0
        $m.Matrix40 = 1; $m.Matrix41 = 1; $m.Matrix42 = 1; $m.Matrix33 = 1
        $attr.SetColorMatrix($m)
    }
    $g.DrawImage($src, (New-Object System.Drawing.Rectangle 0, 0, $size, $size),
                 $crop.X, $crop.Y, $crop.Width, $crop.Height, [System.Drawing.GraphicsUnit]::Pixel, $attr)
    $dir = Split-Path $path
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
    $bmp.Save($path, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
}

Save-Scaled 512 (Join-Path $Out 'logo.png')
foreach ($n in 16, 24, 32, 48, 64, 256) { Save-Scaled $n (Join-Path $Out "logo_$n.png") }
Save-Scaled 256 (Join-Path $AndroidRes 'drawable-nodpi\aes_logo.png')
# status-bar icon: 24 dp
$dpis = @{ 'mdpi' = 24; 'hdpi' = 36; 'xhdpi' = 48; 'xxhdpi' = 72; 'xxxhdpi' = 96 }
foreach ($d in $dpis.Keys) { Save-Scaled $dpis[$d] (Join-Path $AndroidRes "drawable-$d\ic_stat_aes.png") $true }
# Android launcher icon (flet build picks up assets\icon_android.*). flutter_launcher_icons
# already insets the adaptive foreground by 16 % per side (safe zone), so no extra margin;
# background colour: tool.flet.android.adaptive_icon_background in pyproject.toml.
Save-Scaled 1024 (Join-Path $Out 'icon_android.png')
$src.Dispose()
"logos written from $Source"
