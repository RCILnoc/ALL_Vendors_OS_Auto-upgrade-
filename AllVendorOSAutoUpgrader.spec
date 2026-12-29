# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['router_os_upgrader.py'],
    pathex=[],
    binaries=[],
    datas=[('assets', 'assets')],
    hiddenimports=['openpyxl', 'openpyxl.styles', 'openpyxl.utils'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['numpy', 'pandas', 'tensorflow', 'keras', 'django', 'pytest', 'matplotlib', 'scipy', 'grpc', 'google', 'PIL', 'cv2', 'PyQt5', 'PyQt6', 'PySide6'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='AllVendorOSAutoUpgrader',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['assets/railtel_logo.ico'],
)
