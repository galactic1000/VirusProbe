# Builds the command-line tool as a single file in dist/.
# Run from the project folder: pyinstaller scripts/VirusProbe-CLI.spec

import sys

sys.path.insert(0, SPECPATH)
from shared import DOMAINS, ROOT, WINDOWS, windows_details

if WINDOWS:
    icon = str(ROOT / "gui" / "assets" / "icon.ico")
else:
    icon = None

analysis = Analysis(
    [str(ROOT / "cli.py")],
    datas=[DOMAINS],
)

EXE(
    PYZ(analysis.pure),
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    name="VirusProbe-CLI",
    icon=icon,
    version=windows_details("VirusProbe command-line tool"),
    strip=not WINDOWS,  # Windows has no strip tool
)
