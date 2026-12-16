"""Every lazy import loads, including those in code no other test runs."""

import importlib
import pkgutil
import sys
import types

import pytest

import cli
import common
import gui

WINDOWS_ONLY = frozenset({"winreg"})


def _module_names() -> list[str]:
    names = []
    for package in (cli, common, gui):
        names.append(package.__name__)
        names += [info.name for info in pkgutil.walk_packages(package.__path__, f"{package.__name__}.")]
    return names


@pytest.mark.parametrize("name", _module_names())
def test_lazy_imports_load(name: str) -> None:
    module = importlib.import_module(name)
    for key, value in list(module.__dict__.items()):
        if type(value) is not types.LazyImportType:
            continue
        if key in WINDOWS_ONLY and sys.platform != "win32":
            continue
        getattr(module, key)
