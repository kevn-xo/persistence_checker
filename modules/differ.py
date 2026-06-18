# -*- coding: utf-8 -*-
"""
differ.py - Diffs current persistence snapshot against a baseline.

Four categories:
  ADDED    - present now, not in baseline  (highest priority)
  REMOVED  - in baseline, gone now         (possible cleanup after attack)
  MODIFIED - same key, different value     (suspicious change)
  VERIFIED - unchanged from baseline       (clean)

Each ADDED/MODIFIED entry gets a risk score.
Overall risk = sum of all flagged scores.
"""

import logging
from datetime import datetime

log = logging.getLogger("checker.differ")


def _score_entry(entry: dict, risk_weights: dict) -> int:
    """Compute risk score for one entry from its flags + weights."""
    score = entry.get("risk_score", 0)

    if "WMI_EVENT_FILTER"    in entry.get("flags", []):
        score += risk_weights.get("wmi_subscription", 9)
    if "WMI_EVENT_CONSUMER"  in entry.get("flags", []):
        score += risk_weights.get("wmi_subscription", 9)
    if "SUSPICIOUS_PATH"     in entry.get("flags", []):
        score += risk_weights.get("path_suspicious", 5)
    if "EXE_NOT_ON_DISK"     in entry.get("flags", []):
        score += risk_weights.get("nonexistent_path", 6)
    if "RUNS_AS_SYSTEM"      in entry.get("flags", []):
        score += risk_weights.get("system_account", 2)

    return score


def diff(current: dict, baseline: dict,
         risk_weights: dict = None) -> dict:
    """
    Compare current snapshot to baseline.

    Args:
        current:      flat dict from all scanners (current state)
        baseline:     flat dict loaded from saved baseline
        risk_weights: scoring weights from config

    Returns:
        findings dict with ADDED / REMOVED / MODIFIED / VERIFIED lists
        plus overall_risk and risk_level
    """
    risk_weights = risk_weights or {}

    current_keys  = set(current.keys())
    baseline_keys = set(baseline.keys())

    added    = []
    removed  = []
    modified = []
    verified = []

    # ADDED - new entries not in baseline
    for key in current_keys - baseline_keys:
        entry = current[key].copy()
        entry["diff_key"]   = key
        entry["diff_status"]= "ADDED"
        entry["risk_score"] = _score_entry(entry, risk_weights) +                               risk_weights.get("new_entry", 3)
        added.append(entry)
        log.warning(f"ADDED: {key}")

    # REMOVED - baseline entries no longer present
    for key in baseline_keys - current_keys:
        entry = baseline[key].copy() if isinstance(baseline[key], dict) else {}
        entry["diff_key"]   = key
        entry["diff_status"]= "REMOVED"
        entry["risk_score"] = 2   # Low score - could be legitimate uninstall
        removed.append(entry)
        log.info(f"REMOVED: {key}")

    # MODIFIED or VERIFIED - keys present in both
    for key in current_keys & baseline_keys:
        cur_val  = current[key]
        base_val = baseline[key]

        # Compare value_data or command - the actual persistence payload
        cur_data  = (cur_val.get("value_data")  or
                     cur_val.get("command")      or
                     cur_val.get("binary_path")  or "")
        base_data = (base_val.get("value_data")  or
                     base_val.get("command")      or
                     base_val.get("binary_path")  or "")                     if isinstance(base_val, dict) else ""

        if cur_data != base_data:
            entry = cur_val.copy()
            entry["diff_key"]      = key
            entry["diff_status"]   = "MODIFIED"
            entry["baseline_data"] = base_data
            entry["current_data"]  = cur_data
            entry["risk_score"]    = _score_entry(entry, risk_weights) + 4
            modified.append(entry)
            log.warning(f"MODIFIED: {key} | was={base_data[:40]} | now={cur_data[:40]}")
        else:
            entry = cur_val.copy()
            entry["diff_key"]    = key
            entry["diff_status"] = "VERIFIED"
            verified.append(entry)

    # Sort by risk descending
    added.sort(   key=lambda x: x["risk_score"], reverse=True)
    modified.sort(key=lambda x: x["risk_score"], reverse=True)

    overall_risk = (
        sum(e["risk_score"] for e in added) +
        sum(e["risk_score"] for e in modified)
    )

    risk_level = (
        "CRITICAL" if overall_risk >= 30 else
        "HIGH"     if overall_risk >= 15 else
        "MEDIUM"   if overall_risk >= 5  else
        "LOW"
    )

    findings = {
        "diff_time":    datetime.now().isoformat(),
        "overall_risk": overall_risk,
        "risk_level":   risk_level,
        "counts": {
            "added":    len(added),
            "removed":  len(removed),
            "modified": len(modified),
            "verified": len(verified),
            "total":    len(current),
        },
        "added":    added,
        "removed":  removed,
        "modified": modified,
        "verified": verified,
    }

    log.info(
        f"Diff complete | added={len(added)} removed={len(removed)} "
        f"modified={len(modified)} verified={len(verified)} "
        f"risk={risk_level}({overall_risk})"
    )
    return findings
