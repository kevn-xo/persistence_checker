# -*- coding: utf-8 -*-
"""
reg_scanner.py - Scans all Run/RunOnce registry persistence keys.
Returns a flat dict: { "HIVE|path|value_name": entry_dict }
Flat dict structure makes baseline diffing a simple key comparison.
"""

import winreg
import os
import logging

log = logging.getLogger("checker.reg_scanner")

HIVE_MAP = {
    "HKLM": winreg.HKEY_LOCAL_MACHINE,
    "HKCU": winreg.HKEY_CURRENT_USER,
}


def _extract_exe_path(raw_data: str) -> str:
    """
    Extract the actual executable path from a Run key value.
    Handles: plain paths, quoted paths, paths with arguments.
    Examples:
      C:\Windows\notepad.exe          -> C:\Windows\notepad.exe
      "C:\Program Files\app.exe" /run -> C:\Program Files\app.exe
      rundll32.exe shell.dll,Launch     -> rundll32.exe
    """
    if not raw_data:
        return ""
    stripped = raw_data.strip()
    if stripped.startswith('"'):
        # Quoted path - extract between first pair of quotes
        end = stripped.find('"', 1)
        return stripped[1:end] if end > 1 else stripped
    # Unquoted - first token is the executable
    return stripped.split()[0]


def scan(reg_key_configs: list, suspicious_paths: list = None) -> dict:
    """
    Scan all configured Run/RunOnce registry keys.

    Args:
        reg_key_configs:  list of {"hive": "HKLM", "path": "..."}
        suspicious_paths: list of path substrings to flag

    Returns:
        Flat dict: { "HIVE|keypath|valuename": entry_dict }
    """
    suspicious_paths = suspicious_paths or []
    results          = {}

    for key_cfg in reg_key_configs:
        hive_name = key_cfg["hive"]
        key_path  = key_cfg["path"]
        hive      = HIVE_MAP.get(hive_name)

        if not hive:
            log.warning(f"Unknown hive: {hive_name}")
            continue

        try:
            key = winreg.OpenKey(hive, key_path)
        except FileNotFoundError:
            log.debug(f"Key not found: {hive_name}\\{key_path}")
            continue

        try:
            index = 0
            while True:
                try:
                    vname, vdata, vtype = winreg.EnumValue(key, index)
                    exe_path   = _extract_exe_path(vdata)
                    exe_exists = os.path.exists(exe_path) if exe_path else False

                    flags = []
                    risk  = 0

                    if exe_path and not exe_exists:
                        flags.append("EXE_NOT_ON_DISK")
                        risk += 6

                    for sp in suspicious_paths:
                        if sp.lower() in exe_path.lower():
                            flags.append(f"SUSPICIOUS_PATH")
                            risk += 5
                            break

                    # Unique flat key for diffing
                    flat_key = f"{hive_name}|{key_path}|{vname}"

                    results[flat_key] = {
                        "source":      "registry",
                        "hive":        hive_name,
                        "key_path":    key_path,
                        "value_name":  vname,
                        "value_data":  vdata,
                        "exe_path":    exe_path,
                        "exe_exists":  exe_exists,
                        "flags":       flags,
                        "risk_score":  risk,
                    }
                    index += 1

                except OSError:
                    break   # No more values in this key
        finally:
            key.Close()

    log.debug(f"Registry scan complete: {len(results)} entries")
    return results
