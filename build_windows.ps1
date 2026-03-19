param(
    [string]$PythonExe = "python",
    [string]$DistDir = "dist",
    [switch]$Clean
)

$ErrorActionPreference = "Stop"

if ($Clean) {
    Remove-Item -Recurse -Force "build" -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $DistDir -ErrorAction SilentlyContinue
}

& $PythonExe -m pip install --upgrade pip pyinstaller
& $PythonExe -m PyInstaller --noconfirm --clean --distpath $DistDir "wpbt_repair_tool.spec"

Write-Host ""
Write-Host "Build complete."
Write-Host "Unsigned executable: $DistDir\WPBT Vulnerability Repair Tool.exe"
