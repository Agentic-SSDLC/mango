"""Remediation validation — compare current scan against a baseline to show what's fixed."""

import json
import re


def _fingerprint_finding(finding):
    """Create a stable fingerprint for a finding that survives pod hash changes."""
    rule_id = finding.get("rule_id", "")
    ns = finding.get("namespace", "")
    pod = finding.get("pod", "")
    pod_prefix = re.sub(r"-[a-z0-9]{5,10}(-[a-z0-9]{5})?$", "", pod)
    return f"{rule_id}:{ns}:{pod_prefix}"


def compare_with_baseline(current_findings, baseline_path):
    """Compare current findings against a previous JSON scan result.

    Args:
        current_findings: list of finding dicts from the current scan
        baseline_path: path to a previous JSON scan file, or a dict with findings

    Returns dict with comparison (fixed/new/unchanged) and summary.
    """
    if isinstance(baseline_path, dict):
        baseline_data = baseline_path
    else:
        with open(baseline_path) as f:
            baseline_data = json.load(f)

    baseline_findings = baseline_data.get("findings", [])
    baseline_date = baseline_data.get("metadata", {}).get("scan_start", "unknown")

    baseline_fps = {}
    for f in baseline_findings:
        fp = _fingerprint_finding(f)
        baseline_fps[fp] = f

    current_fps = {}
    for f in current_findings:
        fp = _fingerprint_finding(f)
        current_fps[fp] = f

    fixed = []
    for fp, f in baseline_fps.items():
        if fp not in current_fps:
            fixed.append(f)

    new = []
    for fp, f in current_fps.items():
        if fp not in baseline_fps:
            new.append(f)

    unchanged = []
    for fp, f in current_fps.items():
        if fp in baseline_fps:
            unchanged.append(f)

    def _count_by_severity(findings_list):
        counts = {}
        for f in findings_list:
            sev = f.get("severity", "UNKNOWN")
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    return {
        "baseline_file": baseline_path if isinstance(baseline_path, str) else "(in-memory)",
        "baseline_date": baseline_date,
        "comparison": {
            "fixed": fixed,
            "new": new,
            "unchanged": unchanged,
        },
        "summary": {
            "fixed_count": len(fixed),
            "new_count": len(new),
            "unchanged_count": len(unchanged),
            "by_severity": {
                "fixed": _count_by_severity(fixed),
                "new": _count_by_severity(new),
            },
        },
    }
