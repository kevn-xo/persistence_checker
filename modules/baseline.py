# -*- coding: utf-8 -*-
"""
baseline.py - Save, load, and list persistence baselines.

A baseline is a JSON snapshot of all persistence locations
at a known-good point in time. Diffs are made against it.

File naming: baseline_YYYYMMDD_HHMMSS.json
"""

import json
import os
import glob
import logging
from datetime import datetime

log = logging.getLogger("checker.baseline")


def save(snapshot: dict, baseline_dir: str,
         label: str = "") -> str:
    """
    Save a snapshot as a new baseline file.

    Args:
        snapshot:     combined dict from all scanners
        baseline_dir: directory to save into
        label:        optional label appended to filename

    Returns:
        filepath of saved baseline
    """
    os.makedirs(baseline_dir, exist_ok=True)
    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    label = f"_{label}" if label else ""
    fname = f"baseline_{ts}{label}.json"
    fpath = os.path.join(baseline_dir, fname)

    payload = {
        "saved_at":    datetime.now().isoformat(),
        "label":       label,
        "entry_count": len(snapshot),
        "snapshot":    snapshot,
    }

    with open(fpath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)

    log.info(f"Baseline saved: {fpath} ({len(snapshot)} entries)")
    return fpath


def load(baseline_dir: str, filename: str = None) -> dict:
    """
    Load a baseline from disk.

    Args:
        baseline_dir: directory containing baselines
        filename:     specific filename to load.
                      If None, loads the most recent one.

    Returns:
        snapshot dict (flat, keyed by entry identifier)

    Raises:
        FileNotFoundError if no baselines exist
    """
    if filename:
        fpath = os.path.join(baseline_dir, filename)
    else:
        # Find most recent
        files = glob.glob(os.path.join(baseline_dir, "baseline_*.json"))
        if not files:
            raise FileNotFoundError(
                f"No baselines found in {baseline_dir}. "
                f"Run with --baseline save first."
            )
        fpath = max(files, key=os.path.getmtime)

    log.info(f"Loading baseline: {fpath}")
    with open(fpath, encoding="utf-8") as f:
        payload = json.load(f)

    return payload.get("snapshot", {})


def list_baselines(baseline_dir: str) -> list:
    """
    Return list of all baseline files sorted newest first.
    Each entry: {"filename", "saved_at", "entry_count", "filepath"}
    """
    files   = glob.glob(os.path.join(baseline_dir, "baseline_*.json"))
    results = []

    for fpath in sorted(files, key=os.path.getmtime, reverse=True):
        try:
            with open(fpath, encoding="utf-8") as f:
                meta = json.load(f)
            results.append({
                "filename":    os.path.basename(fpath),
                "saved_at":    meta.get("saved_at", "unknown"),
                "entry_count": meta.get("entry_count", 0),
                "label":       meta.get("label", ""),
                "filepath":    fpath,
            })
        except Exception:
            pass

    return results
