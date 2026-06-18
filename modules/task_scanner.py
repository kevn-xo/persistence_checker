# -*- coding: utf-8 -*-
"""
task_scanner.py - Enumerates scheduled tasks via schtasks.
Uses subprocess + CSV parsing - no win32com needed.
Returns flat dict keyed by task name for easy diffing.
"""

import subprocess
import csv
import io
import os
import logging

log = logging.getLogger("checker.task_scanner")


def scan(suspicious_paths: list = None) -> dict:
    """
    Run schtasks /query /fo CSV /v and parse the output.
    Returns flat dict: { "task_name": entry_dict }
    """
    suspicious_paths = suspicious_paths or []
    results          = {}

    try:
        proc = subprocess.run(
            ["schtasks", "/query", "/fo", "CSV", "/v"],
            capture_output = True,
            text           = True,
            encoding       = "utf-8",
            errors         = "replace",
            timeout        = 30,
        )
        output = proc.stdout
    except Exception as e:
        log.error(f"schtasks failed: {e}")
        return results

    # schtasks CSV has a header row then data rows
    # Some rows repeat the header - skip them
    try:
        reader = csv.DictReader(io.StringIO(output))
        for row in reader:
            # Skip header repetitions
            task_name = row.get("TaskName", "").strip()
            if not task_name or task_name == "TaskName":
                continue

            run_as    = row.get("Run As User", "").strip()
            task_cmd  = row.get("Task To Run", "").strip()
            status    = row.get("Status", "").strip()
            next_run  = row.get("Next Run Time", "").strip()
            last_run  = row.get("Last Run Time", "").strip()

            # Extract exe path from task command
            exe_path  = task_cmd.split()[0].strip('"') if task_cmd else ""
            exe_exists = os.path.exists(exe_path) if exe_path else False

            flags = []
            risk  = 0

            # Running as SYSTEM from unusual path = suspicious
            if run_as.upper() in ("SYSTEM", "NT AUTHORITY\\SYSTEM"):
                risk += 2
                flags.append("RUNS_AS_SYSTEM")

            for sp in suspicious_paths:
                if sp.lower() in task_cmd.lower():
                    flags.append("SUSPICIOUS_PATH")
                    risk += 5
                    break

            if exe_path and not exe_exists and exe_path not in ("", "N/A"):
                flags.append("EXE_NOT_ON_DISK")
                risk += 6

            results[task_name] = {
                "source":     "scheduled_task",
                "task_name":  task_name,
                "command":    task_cmd,
                "exe_path":   exe_path,
                "exe_exists": exe_exists,
                "run_as":     run_as,
                "status":     status,
                "next_run":   next_run,
                "last_run":   last_run,
                "flags":      flags,
                "risk_score": risk,
            }

    except Exception as e:
        log.error(f"Task parse error: {e}")

    log.debug(f"Task scan complete: {len(results)} tasks")
    return results
