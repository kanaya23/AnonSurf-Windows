import os
import sys

_PACKAGE_DIR = os.path.abspath(os.path.dirname(__file__))

def rel_path(sub_path):
    """
    Resolves a relative resource path reliably whether running directly
    from source, from project root, or packaged inside PyInstaller.
    """
    base = getattr(sys, "_MEIPASS", _PACKAGE_DIR)
    target = os.path.join(base, sub_path)
    if not os.path.exists(target):
        alt = os.path.join(base, "anonsurf", sub_path)
        if os.path.exists(alt):
            return alt
    return target

from .gui import start_gui

__all__ = ["start_gui", "rel_path"]
