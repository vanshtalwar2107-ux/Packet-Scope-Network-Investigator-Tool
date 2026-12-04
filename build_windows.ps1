# Build standalone PacketScope.exe (Windows 64-bit)
$ErrorActionPreference = "Stop"

Write-Host "Installing/checking PyInstaller..." -ForegroundColor White
py -3 -m pip install --upgrade pyinstaller

Write-Host "Building PacketScope.exe..." -ForegroundColor White
$argsList = @(
    "--noconfirm",
    "--onefile",
    "--windowed",
    "--name", "PacketScope",
    "--hidden-import", "packetscope_gui",
    "--hidden-import", "packetscope_core",
    "--hidden-import", "packetscope_live",
    "--hidden-import", "packetscope_integrations",
    "--hidden-import", "packetscope_meta",
    "--hidden-import", "packetscope_scapy",
    "--hidden-import", "packetscope_ui"
)

if (Test-Path "assets\packetscope.ico") {
    $argsList += @("--icon", "assets\packetscope.ico")
}
if (Test-Path "assets") {
    $argsList += @("--add-data", "assets;assets")
}

if (Test-Path "examples\sample.pcap") {
    $argsList += @("--add-data", "examples\sample.pcap;examples")
}

$argsList += "packetscope.py"
py -3 -m PyInstaller @argsList

Write-Host "`nDone! Your executable is at: dist\PacketScope.exe" -ForegroundColor Green
