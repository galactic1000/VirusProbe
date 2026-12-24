# Builds the desktop app in dist/: a single file on Windows and Linux, VirusProbe-GUI.app on macOS.
# Run from the project folder: pyinstaller scripts/VirusProbe-GUI.spec

import re
import sys
from pkgutil import iter_modules

import PIL

sys.path.insert(0, SPECPATH)
from shared import DOMAINS, LINUX, MACOS, ROOT, VERSION, WINDOWS, windows_details

icon = str(ROOT / "gui" / "assets" / ("icon.ico" if WINDOWS else "icon.png"))  # only the one in use is shipped
# Imported from C on Linux, so PyInstaller misses it.
hidden_imports = ["PIL._tkinter_finder"] if LINUX else []

# Parts of Pillow the app doesn't use. Of the image formats, it needs .png and .ico, which uses .bmp.
UNUSED = re.compile(r"PIL\.((?!Png|Ico|Bmp)\w+ImagePlugin|Image(Cms|Draw2|Path|Qt|Show|Win))")

analysis = Analysis(
    [str(ROOT / "gui.py")],
    datas=[(icon, "gui/assets"), DOMAINS],
    hiddenimports=hidden_imports,
    excludes=[name for _, name, _ in iter_modules(PIL.__path__, "PIL.") if UNUSED.fullmatch(name)],
)

if MACOS:
    # A Mac app is a folder, wrapped as an .app.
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
