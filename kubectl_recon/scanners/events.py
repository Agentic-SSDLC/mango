"""Cluster event monitoring."""

import sys
from collections import Counter

from kubectl_recon.client import get_json


def get_event_summary(namespace=None, all_namespaces=False):
    """
    Offline Logic: Fetches 'Warning' type events and summarizes them.
    Returns: (summary_text, warning_message)
    """
    print("⚡ Running offline analysis on cluster events...", file=sys.stderr)

    items = get_json(
        "events", namespace=namespace, all_namespaces=all_namespaces, extra_args=["--field-selector", "type=Warning"]
    )

    if not items:
        return "No active 'Warning' events detected in the cluster.", None

    summary_stats = Counter()
    detailed_samples = []
    for item in items:
        reason = item.get("reason", "Unknown")
        obj = item.get("involvedObject", {})
        kind = obj.get("kind", "Unknown")
        name = obj.get("name", "Unknown")
        message = item.get("message", "")
        key = f"{reason} on {kind}"
        summary_stats[key] += 1
        if len(detailed_samples) < 10:
            detailed_samples.append(f"- [{reason}] {kind}/{name}: {message}")

    summary_text = "--- OFFLINE EVENT ANALYSIS (WARNINGS ONLY) ---\n"
    summary_text += "The following active errors were detected by the script pre-processor:\n"
    for key, count in summary_stats.most_common(5):
        summary_text += f"- {key}: {count} occurrences\n"
    summary_text += "\nRecent Sample Messages:\n" + "\n".join(list(set(detailed_samples)))
    return summary_text, None
