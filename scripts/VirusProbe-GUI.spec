# Builds the desktop app in dist/: a single file on Windows and Linux, VirusProbe-GUI.app on macOS.
# Run from the project folder: pyinstaller scripts/VirusProbe-GUI.spec

import sys

sys.path.insert(0, SPECPATH)
from shared import DOMAINS, LINUX, MACOS, ROOT, VERSION, WINDOWS, windows_details

# Windows uses icon.ico; macOS and Linux use icon.png. Only the one in use is shipped.
if WINDOWS:
    icon = str(ROOT / "gui" / "assets" / "icon.ico")
else:
    icon = str(ROOT / "gui" / "assets" / "icon.png")

# On Linux Pillow imports PIL._tkinter_finder from C code to reach Tk, so PyInstaller can't see it.
if LINUX:
    hidden_imports = ["PIL._tkinter_finder"]
else:
    hidden_imports = []

analysis = Analysis(
    [str(ROOT / "gui.py")],
    datas=[(icon, "gui/assets"), DOMAINS],
    hiddenimports=hidden_imports,
    excludes=["PIL.AvifImagePlugin", "PIL.WebPImagePlugin", "PIL.ImageCms"],  # unused, with their compiled parts
)

if MACOS:
    # A Mac app is a folder: the program and its files, wrapped as an .app.
    program = EXE(
        PYZ(analysis.pure),
        analysis.scripts,
        exclude_binaries=True,
        name="VirusProbe-GUI",
        console=False,
        icon=icon,
        strip=True,
    )
    folder = COLLECT(
        program,
        analysis.binaries,
        analysis.datas,
        name="VirusProbe-GUI",
        strip=True,
    )
    BUNDLE(
        folder,
        name="VirusProbe-GUI.app",
        icon=icon,
        version=VERSION,
    )
else:
    EXE(
        PYZ(analysis.pure),
        analysis.scripts,
        analysis.binaries,
        analysis.datas,
        name="VirusProbe-GUI",
        console=False,
        icon=icon,  # PyInstaller ignores it on Linux
        version=windows_details("VirusProbe"),
        strip=not WINDOWS,  # Windows has no strip tool
    )
