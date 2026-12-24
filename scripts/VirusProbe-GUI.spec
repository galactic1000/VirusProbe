# Builds the desktop app in dist/: a single file on Windows and Linux, VirusProbe-GUI.app on macOS.
# Run from the project folder: pyinstaller scripts/VirusProbe-GUI.spec

import re
import sys

sys.path.insert(0, SPECPATH)
from shared import DOMAINS, MACOS, ROOT, VERSION, WINDOWS, windows_details

assets = ROOT / "gui" / "assets"
icon = str(assets / ("icon.ico" if WINDOWS else "icon.png"))  # only the one in use is shipped

# Parts of Qt the app doesn't use: about a third of the download.
UNUSED = re.compile(
    r"opengl32sw|Qt6?(Network|Svg|Pdf|VirtualKeyboard|Qml\w*|Quick\w*)\b"
    r"|translations/|plugins/(tls|networkinformation|generic|iconengines|imageformats/(?!qico)"
    r"|platforms/(?!(lib)?q(windows|cocoa|xcb|wayland)))",
)


def used(entries):
    return [entry for entry in entries if not UNUSED.search(entry[0].replace("\\", "/"))]


analysis = Analysis(
    [str(ROOT / "gui.py")],
    datas=[
        (icon, "gui/assets"),
        (str(assets / "theme.qss"), "gui/assets"),
        (str(assets / "icons"), "gui/assets/icons"),
        (str(assets / "licenses"), "gui/assets/licenses"),
        DOMAINS,
    ],
    excludes=["PySide6.QtNetwork", "PySide6.QtOpenGL", "PySide6.QtOpenGLWidgets"],  # PySide6 runs without them
)
analysis.binaries = used(analysis.binaries)
analysis.datas = used(analysis.datas)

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
