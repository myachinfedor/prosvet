param(
  [string]$Name = "shot",
  [string]$Tab = "dashboard",
  [string]$Theme = "dark",
  [string]$Auto = "",
  [int]$WaitMs = 3200,
  [string]$Exe = "C:\prosvet-build\debug\prosvet.exe"
)
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public class PWCap {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
}
"@
$env:PROSVET_RUNTIME = Join-Path (Split-Path $PSScriptRoot -Parent) "dist\Prosvet\runtime"
$env:PROSVET_DATA = "C:\prosvet-test-data"
$env:PROSVET_TAB = $Tab
$env:PROSVET_THEME = $Theme
$env:PROSVET_AUTO = $Auto
$shots = Join-Path $env:TEMP "prosvet-shots"
New-Item -ItemType Directory -Force -Path $shots | Out-Null
$p = Start-Process -FilePath $Exe -PassThru
Start-Sleep -Milliseconds $WaitMs
$p.Refresh()
$h = $p.MainWindowHandle
if ($h -eq [IntPtr]::Zero) { "no window for $Name"; exit 1 }
[PWCap]::ShowWindow($h, 9) | Out-Null
[PWCap]::SetWindowPos($h, [IntPtr](-1), 0, 0, 0, 0, 0x0013) | Out-Null
[PWCap]::BringWindowToTop($h) | Out-Null
[PWCap]::SetForegroundWindow($h) | Out-Null
Start-Sleep -Milliseconds 500
$r = New-Object PWCap+RECT
[PWCap]::GetWindowRect($h, [ref]$r) | Out-Null
$w = $r.Right - $r.Left; $hh = $r.Bottom - $r.Top
$bmp = New-Object System.Drawing.Bitmap $w, $hh
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($r.Left, $r.Top, 0, 0, (New-Object System.Drawing.Size $w, $hh))
$out = Join-Path $shots "$Name.png"
$bmp.Save($out, [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
[PWCap]::SetWindowPos($h, [IntPtr](-2), 0, 0, 0, 0, 0x0013) | Out-Null
"saved $out ($w x $hh)"
Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400
