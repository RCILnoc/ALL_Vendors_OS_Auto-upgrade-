@echo off
cd /d "%~dp0"
python -m PyInstaller --clean --noconfirm --onefile --windowed --name AllVendorOSAutoUpgrader ^
  --icon "assets\railtel_logo.ico" --add-data "assets;assets" ^
  --hidden-import openpyxl --hidden-import openpyxl.styles --hidden-import openpyxl.utils ^
  --exclude-module numpy --exclude-module pandas --exclude-module tensorflow --exclude-module keras ^
  --exclude-module django --exclude-module pytest --exclude-module matplotlib --exclude-module scipy ^
  --exclude-module grpc --exclude-module google --exclude-module PIL --exclude-module cv2 ^
  --exclude-module PyQt5 --exclude-module PyQt6 --exclude-module PySide6 ^
  router_os_upgrader.py
echo.
if exist "dist\AllVendorOSAutoUpgrader.exe" (
  echo Build complete: dist\AllVendorOSAutoUpgrader.exe
) else (
  echo Build failed! Check output above.
)
pause
