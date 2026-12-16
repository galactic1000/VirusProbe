"""Settings both spec files use."""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = sys.platform == "win32"
MACOS = sys.platform == "darwin"
LINUX = sys.platform.startswith("linux")

# From TOOL_VERSION, so builds always match the code.
VERSION = re.search(r'TOOL_VERSION = "(.+)"', (ROOT / "common" / "__init__.py").read_text()).group(1)

# The list of top-level domains. Without it the programs stop at startup.
DOMAINS = (str(ROOT / "common" / "data"), "common/data")


def windows_details(description):
    """The details Windows shows in a file's Properties, and the name Task Manager shows."""
    if not WINDOWS:
        return None
    # Only on Windows: it needs pefile, which PyInstaller installs only there.
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo,
        StringFileInfo,
        StringStruct,
        StringTable,
        VarFileInfo,
        VarStruct,
        VSVersionInfo,
    )

    version_numbers = (*map(int, VERSION.split(".")), 0)
    texts = [
        StringStruct("FileDescription", description),
        StringStruct("FileVersion", VERSION),
        StringStruct("ProductName", "VirusProbe"),
        StringStruct("ProductVersion", VERSION),
    ]
    return VSVersionInfo(
        ffi=FixedFileInfo(filevers=version_numbers, prodvers=version_numbers),
        kids=[
            StringFileInfo([StringTable("040904B0", texts)]),  # 0409 = US English, 04B0 = Unicode
            VarFileInfo([VarStruct("Translation", [0x0409, 0x04B0])]),
        ],
    )
