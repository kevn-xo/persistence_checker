# -*- coding: utf-8 -*-
"""
main.py - Persistence Checker
Usage:
  python main.py --baseline save          # Capture known-good state
  python main.py --baseline load          # Diff against saved baseline
  python main.py --baseline list          # List all saved baselines
  python main.py --output html            # HTML report
  python main.py --output json            # JSON report
  python main.py --dry-run                # Scan + print, no files written
  python main.py --risk-threshold 5       # Only show items scoring >= 5
  python main.py --config custom.json
"""

import argparse, json, os, sys
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from modules.logger          import get_logger
from modules.reg_scanner     import scan as reg_scan
from modules.task_scanner    import scan as task_scan
from modules.service_scanner import scan as svc_scan
from modules.startup_scanner import scan as startup_scan
from modules.wmi_scanner     import scan as wmi_scan
from modules.baseline        import save, load, list_baselines
from modules.differ          import diff


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def collect_snapshot(cfg: dict, log) -> dict:
    """Run all scanners and merge into one flat dict."""
    snapshot = {}

    log.info("Scanning registry Run keys...")
    snapshot.update(reg_scan(
        cfg["registry_run_keys"],
        cfg["suspicious_paths"]
    ))
    log.info(f"  {len(snapshot)} entries so far.")

    log.info("Scanning scheduled tasks...")
    tasks = task_scan(cfg["suspicious_paths"])
    snapshot.update(tasks)
    log.info(f"  +{len(tasks)} tasks.")

    log.info("Scanning auto-start services...")
    svcs = svc_scan(cfg["suspicious_paths"])
    snapshot.update(svcs)
    log.info(f"  +{len(svcs)} services.")

    log.info("Scanning startup folders...")
    startup = startup_scan(
        cfg["startup_folders"],
        cfg["suspicious_paths"]
    )
    snapshot.update(startup)
    log.info(f"  +{len(startup)} startup files.")

    log.info("Scanning WMI subscriptions...")
    wmi_subs = wmi_scan()
    snapshot.update(wmi_subs)
    if wmi_subs:
        log.warning(f"  *** {len(wmi_subs)} WMI subscriptions found! ***")

    log.info(f"Total snapshot entries: {len(snapshot)}")
    return snapshot


def save_report_json(findings: dict, report_dir: str) -> str:
    os.makedirs(report_dir, exist_ok=True)
    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    fpath = os.path.join(report_dir, f"persistence_{ts}.json")
    with open(fpath, "w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2, default=str)
    return fpath


def save_report_html(findings: dict, report_dir: str) -> str:
    os.makedirs(report_dir, exist_ok=True)
    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    fpath = os.path.join(report_dir, f"persistence_{ts}.html")

    risk_color = {
        "CRITICAL": "#e74c3c", "HIGH": "#e67e22",
        "MEDIUM":   "#f39c12", "LOW":  "#27ae60",
    }.get(findings.get("risk_level", "LOW"), "#27ae60")

    def rows(entries, cols):
        html = ""
        for e in entries:
            flagged = bool(e.get("flags"))
            cls     = ' class="flagged"' if flagged else ""
            html   += f"<tr{cls}>"
            for c in cols:
                val = str(e.get(c, ""))[:80]
                html += f"<td>{val}</td>"
            html += "</tr>"
        return html

    c = findings.get("counts", {})

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>Persistence Report {ts}</title>
<style>
  body{{font-family:'Segoe UI',sans-serif;background:#0f0f0f;
       color:#e0e0e0;padding:20px}}
  h1,h2{{color:#00d4ff}}
  h1{{border-bottom:2px solid #00d4ff;padding-bottom:8px}}
  .badge{{display:inline-block;padding:5px 14px;border-radius:4px;
          font-weight:bold;color:#fff;background:{risk_color}}}
  .summary{{display:grid;grid-template-columns:repeat(4,1fr);
            gap:10px;margin:16px 0}}
  .card{{background:#1a1a2e;border:1px solid #333;border-radius:6px;
         padding:12px;text-align:center}}
  .card .num{{font-size:1.8em;font-weight:bold;color:#00d4ff}}
  .card .lbl{{color:#888;font-size:0.8em;text-transform:uppercase}}
  table{{width:100%;border-collapse:collapse;font-size:0.83em;margin:8px 0}}
  th{{background:#1a1a2e;color:#00d4ff;padding:7px;text-align:left;
      border-bottom:2px solid #333}}
  td{{padding:5px 7px;border-bottom:1px solid #222}}
  tr.flagged td{{background:#2d1515;color:#ff6b6b}}
  tr:hover td{{background:#1a1a2e}}
</style></head><body>
<h1>Persistence Checker Report</h1>
<p>Generated: <strong>{ts}</strong></p>
<p>Risk: <span class="badge">{findings.get("risk_level","?")}
   (score: {findings.get("overall_risk",0)})</span></p>

<div class="summary">
  <div class="card"><div class="num">{c.get("added",0)}</div>
    <div class="lbl">Added</div></div>
  <div class="card"><div class="num">{c.get("removed",0)}</div>
    <div class="lbl">Removed</div></div>
  <div class="card"><div class="num">{c.get("modified",0)}</div>
    <div class="lbl">Modified</div></div>
  <div class="card"><div class="num">{c.get("verified",0)}</div>
    <div class="lbl">Verified</div></div>
</div>

<h2>Added (new since baseline)</h2>
<table><thead><tr><th>Key</th><th>Source</th>
  <th>Value/Command</th><th>Flags</th><th>Risk</th></tr></thead><tbody>
{rows(findings.get("added",[]),
      ["diff_key","source","value_data","flags","risk_score"])}
</tbody></table>

<h2>Modified (changed since baseline)</h2>
<table><thead><tr><th>Key</th><th>Was</th>
  <th>Now</th><th>Risk</th></tr></thead><tbody>
{rows(findings.get("modified",[]),
      ["diff_key","baseline_data","current_data","risk_score"])}
</tbody></table>

<h2>Removed (in baseline, now gone)</h2>
<table><thead><tr><th>Key</th><th>Source</th></tr></thead><tbody>
{rows(findings.get("removed",[]), ["diff_key","source"])}
</tbody></table>

<h2>Verified (unchanged)</h2>
<table><thead><tr><th>Key</th><th>Source</th>
  <th>Value/Command</th></tr></thead><tbody>
{rows(findings.get("verified",[]),
      ["diff_key","source","value_data"])}
</tbody></table>
</body></html>"""

    with open(fpath, "w", encoding="utf-8") as f:
        f.write(html)
    return fpath


def run(args, cfg, log):
    baseline_dir = os.path.join(BASE_DIR, cfg["baseline_dir"])
    report_dir   = os.path.join(BASE_DIR, cfg["report_dir"])

    # --- List baselines ---
    if args.baseline == "list":
        baselines = list_baselines(baseline_dir)
        if not baselines:
            print("No baselines saved yet.")
        for b in baselines:
            print(f"  {b['filename']} | {b['saved_at']} "
                  f"| {b['entry_count']} entries")
        return

    # --- Collect current snapshot ---
    log.info("Collecting persistence snapshot...")
    snapshot = collect_snapshot(cfg, log)

    # --- Save baseline ---
    if args.baseline == "save":
        if args.dry_run:
            log.info("DRY-RUN: would save baseline.")
            print(f"DRY-RUN: snapshot has {len(snapshot)} entries.")
            return
        fpath = save(snapshot, baseline_dir, label=args.label or "")
        log.info(f"Baseline saved: {fpath}")
        print(f"Baseline saved: {fpath}")
        print(f"Entries: {len(snapshot)}")
        return

    # --- Diff against baseline ---
    if args.baseline == "load":
        try:
            baseline = load(baseline_dir, filename=args.filename)
        except FileNotFoundError as e:
            log.error(str(e))
            print(str(e))
            return

        findings = diff(snapshot, baseline, cfg["risk_weights"])

        # Apply risk threshold filter
        threshold = args.risk_threshold or cfg.get("risk_threshold", 0)
        findings["added"]    = [e for e in findings["added"]
                                 if e["risk_score"] >= threshold]
        findings["modified"] = [e for e in findings["modified"]
                                 if e["risk_score"] >= threshold]

        # Print summary always
        print(f"\n{'='*55}")
        print(f"  PERSISTENCE CHECK COMPLETE")
        print(f"{'='*55}")
        print(f"  Risk Level   : {findings['risk_level']} "
              f"(score={findings['overall_risk']})")
        print(f"  Added        : {findings['counts']['added']}")
        print(f"  Removed      : {findings['counts']['removed']}")
        print(f"  Modified     : {findings['counts']['modified']}")
        print(f"  Verified     : {findings['counts']['verified']}")

        if findings["added"]:
            print(f"\n  NEW ENTRIES (investigate):")
            for e in findings["added"][:10]:
                print(f"    [{e['risk_score']}] {e['diff_key']}")
                print(f"         {e.get('value_data','')[:60]}")
                if e.get("flags"):
                    print(f"         flags: {e['flags']}")

        if args.dry_run:
            log.info("DRY-RUN: no files written.")
            return

        if args.output in ("html", "both"):
            path = save_report_html(findings, report_dir)
            print(f"\nHTML report: {path}")
        if args.output in ("json", "both"):
            path = save_report_json(findings, report_dir)
            print(f"JSON report: {path}")

        return

    # Default: just scan and print without diff
    print(f"Snapshot collected: {len(snapshot)} persistence entries.")
    print("Use --baseline save to capture, --baseline load to diff.")


def main():
    parser = argparse.ArgumentParser(
        description="Persistence Checker - scan, baseline, diff."
    )
    parser.add_argument("--baseline",
                        choices=["save","load","list"],
                        default="load",
                        help="save=capture baseline | load=diff | list=show all")
    parser.add_argument("--output",
                        choices=["html","json","both"],
                        default="html")
    parser.add_argument("--dry-run",       action="store_true")
    parser.add_argument("--risk-threshold",type=int, default=None,
                        help="Min risk score to include in report")
    parser.add_argument("--filename",      default=None,
                        help="Specific baseline filename to load")
    parser.add_argument("--label",         default="",
                        help="Label to append to baseline filename")
    parser.add_argument("--config",
                        default=os.path.join(BASE_DIR, "config.json"))
    args   = parser.parse_args()
    cfg    = load_config(args.config)
    log    = get_logger(
        "checker",
        os.path.join(BASE_DIR, cfg["log_file"])
    )
    run(args, cfg, log)


if __name__ == "__main__":
    main()
