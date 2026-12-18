#Requires -Version 5.1
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
$assets=Join-Path $PSScriptRoot 'assets';New-Item -ItemType Directory -Path $assets -Force|Out-Null
$entries=@()
foreach($size in @(16,24,32,48,64,128,256)){
    $bitmap=New-Object Drawing.Bitmap($size,$size)
    $graphics=[Drawing.Graphics]::FromImage($bitmap);$graphics.SmoothingMode='AntiAlias';$graphics.Clear([Drawing.Color]::Transparent)
    $graphics.ScaleTransform(($size/256.0),($size/256.0))
    $shape=New-Object Drawing.Drawing2D.GraphicsPath
    foreach($arc in @(@(8,8,64,64,180),@(184,8,64,64,270),@(184,184,64,64,0),@(8,184,64,64,90))){$shape.AddArc($arc[0],$arc[1],$arc[2],$arc[3],$arc[4],90)};$shape.CloseFigure()
    $brush=New-Object Drawing.SolidBrush([Drawing.ColorTranslator]::FromHtml('#2563EB'));$graphics.FillPath($brush,$shape)
    $pen=New-Object Drawing.Pen([Drawing.Color]::White,14);$pen.StartCap='Round';$pen.EndCap='Round'
    foreach($radius in @(100,70,40)){$graphics.DrawArc($pen,(128-$radius),(190-$radius),(2*$radius),(2*$radius),220,100)}
    $dot=New-Object Drawing.SolidBrush([Drawing.Color]::White);$graphics.FillEllipse($dot,116,178,24,24)
    $stream=New-Object IO.MemoryStream;$bitmap.Save($stream,[Drawing.Imaging.ImageFormat]::Png);$entries+=,[pscustomobject]@{Size=$size;Bytes=$stream.ToArray()}
    if($size -eq 256){$bitmap.Save((Join-Path $assets 'app.png'),[Drawing.Imaging.ImageFormat]::Png)}
    $stream.Dispose();$graphics.Dispose();$bitmap.Dispose();$shape.Dispose();$brush.Dispose();$pen.Dispose();$dot.Dispose()
}
$file=[IO.File]::Create((Join-Path $assets 'app.ico'));$writer=New-Object IO.BinaryWriter($file)
try{
    $writer.Write([uint16]0);$writer.Write([uint16]1);$writer.Write([uint16]$entries.Count);$offset=6+16*$entries.Count
    foreach($entry in $entries){$dimension=if($entry.Size -eq 256){0}else{$entry.Size};$writer.Write([byte]$dimension);$writer.Write([byte]$dimension);$writer.Write([uint16]0);$writer.Write([uint16]1);$writer.Write([uint16]32);$writer.Write([uint32]$entry.Bytes.Length);$writer.Write([uint32]$offset);$offset+=$entry.Bytes.Length}
    foreach($entry in $entries){$writer.Write([byte[]]$entry.Bytes)}
}finally{$writer.Dispose();$file.Dispose()}
