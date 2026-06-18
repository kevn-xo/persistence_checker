# -*- coding: utf-8 -*-
"""
service_scanner.py - Scans auto-start services.
New auto-start services since baseline = persistence indicator.
Returns flat dict keyed by service name.
"""

import win32service
import logging

log = logging.getLogger("checker.service_scanner")

STATE_MAP = {
    1:"STOPPED", 2:"START_PENDING", 3:"STOP_PENDING",
    4:"RUNNING",  5:"CONTINUE_PENDING", 6:"PAUSED",
}


def scan(suspicious_paths: list = None) -> dict:
    """
    Enumerate all Win32 auto-start services.
    Returns flat dict: { "service_name": entry_dict }
    """
    suspicious_paths = suspicious_paths or []
    results = {}
    scm     = None

    try:
        scm = win32service.OpenSCManager(
            None, None,
            win32service.SC_MANAGER_ENUMERATE_SERVICE
        )

        raw = win32service.EnumServicesStatus(
            scm,
            win32service.SERVICE_WIN32,
            win32service.SERVICE_STATE_ALL,
        )

        for name, display_name, status in raw:
            state = STATE_MAP.get(status[1], "UNKNOWN")

            # Get binary path and start mode
            try:
                sh  = win32service.OpenService(
                    scm, name,
                    win32service.SERVICE_QUERY_CONFIG
                )
                cfg_raw    = win32service.QueryServiceConfig(sh)
                win32service.CloseServiceHandle(sh)
                start_type  = cfg_raw[1]   # 2=Auto, 3=Manual, 4=Disabled
                binary_path = cfg_raw[3] or ""
                svc_account = cfg_raw[7] or ""
            except Exception:
                start_type  = -1
                binary_path = ""
                svc_account = ""

            # Only track auto-start services
            if start_type != 2:
                continue

            flags = []
            risk  = 0

            for sp in suspicious_paths:
                if sp.lower() in binary_path.lower():
                    flags.append("SUSPICIOUS_PATH")
                    risk += 5
                    break

            if state == "STOPPED":
                flags.append("AUTO_BUT_STOPPED")
                risk += 2

            results[name] = {
                "source":       "service",
                "name":         name,
                "display_name": display_name,
                "state":        state,
                "binary_path":  binary_path,
                "svc_account":  svc_account,
                "flags":        flags,
                "risk_score":   risk,
            }

    except Exception as e:
        log.error(f"Service scan error: {e}")

    finally:
        if scm:
            win32service.CloseServiceHandle(scm)

    log.debug(f"Service scan complete: {len(results)} auto-start services")
    return results
