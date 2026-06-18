# -*- coding: utf-8 -*-
"""
startup_scanner.py - Scans startup folders for persistence files.
Files dropped here execute automatically at user login.
Returns flat dict keyed by filepath.
"""

import os
import logging

log = logging.getLogger("checker.startup_scanner")


def scan(startup_folders: list, suspicious_paths: list = None) -> dict:
    """
    Enumerate all files in startup folders.
    Returns flat dict: { "filepath": entry_dict }
    """
    suspicious_paths = suspicious_paths or []
    results          = {}

    for folder in startup_folders:
        if not os.path.exists(folder):
            log.debug(f"Startup folder not found: {folder}")
            continue

        try:
            for fname in os.listdir(folder):
                fpath = os.path.join(folder, fname)
                if not os.path.isfile(fpath):
                    continue

                try:
                    size  = os.path.getsize(fpath)
                    mtime = os.path.getmtime(fpath)
                except OSError:
                    size  = 0
                    mtime = 0

                flags = []
                risk  = 0

                ext = os.path.splitext(fname)[1].lower()
                if ext in (".exe",".bat",".cmd",".vbs",".ps1",".js",".jar"):
                    flags.append(f"EXECUTABLE_EXTENSION:{ext}")
                    risk += 4

                results[fpath] = {
                    "source":   "startup_folder",
                    "folder":   folder,
                    "filename": fname,
                    "filepath": fpath,
                    "size":     size,
                    "mtime":    mtime,
                    "flags":    flags,
                    "risk_score": risk,
                }

        except Exception as e:
            log.error(f"Startup folder scan error ({folder}): {e}")

    log.debug(f"Startup scan complete: {len(results)} files")
    return results
