"""Cluster event monitoring."""

import json
import sys
import subprocess
from collections import Counter
from kubectl_recon.constants import OC


def get_event_summary(namespace=None, all_namespaces=False):
    """
    Offline Logic: Fetches 'Warning' type events and summarizes them.
    Returns: (summary_text, warning_message)
    """
    print(f"⚡ Running offline analysis on cluster events...", file=sys.stderr)
    cmd = [OC, "get", "events", "--field-selector", "type=Warning", "-o", "json"]
    if all_namespaces:
        cmd.append("--all-namespaces")
    elif namespace:
        cmd.extend(["-n", namespace])

    try:
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

        # Handle empty output
        if not output or not output.strip():
            return "No events data available (empty response).", None

        # Parse JSON with error handling
        try:
            items = json.loads(output).get("items", [])
        except json.JSONDecodeError as json_err:
            warning = f"⚠️  WARNING: Invalid JSON response when fetching events: {json_err}"
            print(warning, file=sys.stderr)
            return "Unable to parse events data.", warning
    except subprocess.CalledProcessError as e:
        error_msg = e.stderr.decode("utf-8") if e.stderr else str(e)
        if "forbidden" in error_msg.lower() or "unauthorized" in error_msg.lower():
            warning = "⚠️  WARNING: Insufficient permissions to fetch events."
            print(warning, file=sys.stderr)
            return "Unable to fetch events (insufficient permissions).", warning
        return "Unable to fetch events.", None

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


