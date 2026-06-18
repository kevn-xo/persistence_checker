# -*- coding: utf-8 -*-
"""
wmi_scanner.py - Scans WMI event subscriptions.
Sophisticated malware uses __EventFilter + __EventConsumer
to survive reboots without touching registry or Task Scheduler.
Most clean machines have ZERO entries here.
ANY entry = high priority investigation.
"""

import wmi
import logging

log = logging.getLogger("checker.wmi_scanner")


def scan() -> dict:
    """
    Query WMI for event subscriptions (persistence via WMI).
    Returns flat dict: { "filter_name": entry_dict }
    """
    results = {}

    try:
        c = wmi.WMI()

        # Query __EventFilter - defines WHAT event triggers the action
        filters = c.query("SELECT * FROM __EventFilter")
        for f in filters:
            name = getattr(f, "Name", "unknown")
            results[f"filter|{name}"] = {
                "source":       "wmi_subscription",
                "type":         "__EventFilter",
                "name":         name,
                "query":        getattr(f, "Query", ""),
                "query_lang":   getattr(f, "QueryLanguage", ""),
                "flags":        ["WMI_EVENT_FILTER"],
                "risk_score":   9,   # ANY WMI subscription is high risk
            }

        # Query __EventConsumer - defines WHAT ACTION runs
        consumers = c.query(
            "SELECT * FROM __EventConsumer"
        )
        for con in consumers:
            name = getattr(con, "Name", "unknown")
            results[f"consumer|{name}"] = {
                "source":       "wmi_subscription",
                "type":         "__EventConsumer",
                "name":         name,
                "command":      getattr(con, "CommandLineTemplate", ""),
                "script":       getattr(con, "ScriptText", ""),
                "flags":        ["WMI_EVENT_CONSUMER"],
                "risk_score":   9,
            }

    except Exception as e:
        log.error(f"WMI subscription scan error: {e}")

    if results:
        log.warning(f"WMI subscriptions found: {len(results)} - investigate!")
    else:
        log.debug("WMI scan: no subscriptions found (clean).")

    return results
