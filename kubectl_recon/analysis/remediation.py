"""Remediation validation — compare current scan against a baseline to show what's fixed."""

import json
import re

from kubectl_recon.client import auth_can_i, get_single_json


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

    reverification = _reverify_fixed(fixed)

    return {
        "baseline_file": baseline_path if isinstance(baseline_path, str) else "(in-memory)",
        "baseline_date": baseline_date,
        "comparison": {
            "fixed": fixed,
            "new": new,
            "unchanged": unchanged,
        },
        "reverification": reverification,
        "summary": {
            "fixed_count": len(fixed),
            "new_count": len(new),
            "unchanged_count": len(unchanged),
            "confirmed_fixed": sum(1 for r in reverification if r["status"] == "CONFIRMED_FIXED"),
            "by_severity": {
                "fixed": _count_by_severity(fixed),
                "new": _count_by_severity(new),
            },
        },
    }


RBAC_RULES = {"K8S-SEC-030", "K8S-SEC-031", "K8S-SEC-032", "K8S-SEC-033"}
POD_RULES = {"K8S-SEC-001", "K8S-SEC-002", "K8S-SEC-003"}


def _reverify_fixed(fixed_findings):
    """Re-verify fixed findings to confirm the fix actually works."""
    results = []
    for f in fixed_findings:
        rule_id = f.get("rule_id", "")
        ns = f.get("namespace", "default")
        pod = f.get("pod", "")
        result = {"rule_id": rule_id, "namespace": ns, "pod": pod, "status": "NOT_VERIFIED", "evidence": ""}

        if rule_id in RBAC_RULES:
            sa_name = _extract_sa_name(f)
            if sa_name:
                verb = "list" if rule_id == "K8S-SEC-030" else "*"
                resource = "secrets" if rule_id == "K8S-SEC-030" else "*"
                still_has = auth_can_i(verb, resource, sa_namespace=ns, sa_name=sa_name)
                if still_has:
                    result["status"] = "STILL_PRESENT"
                    result["evidence"] = f"SA '{sa_name}' still has {verb} {resource} access"
                else:
                    result["status"] = "CONFIRMED_FIXED"
                    result["evidence"] = f"SA '{sa_name}' no longer has {verb} {resource} access"
        elif rule_id in POD_RULES:
            if pod:
                pod_data = get_single_json("pod", pod, namespace=ns)
                if not pod_data:
                    result["status"] = "CONFIRMED_FIXED"
                    result["evidence"] = f"Pod '{pod}' no longer exists"
                else:
                    spec = pod_data.get("spec", {})
                    check_map = {
                        "K8S-SEC-001": lambda s: any(
                            c.get("securityContext", {}).get("privileged") for c in s.get("containers", [])
                        ),
                        "K8S-SEC-002": lambda s: s.get("hostNetwork", False),
                        "K8S-SEC-003": lambda s: s.get("hostPID", False),
                    }
                    check_fn = check_map.get(rule_id)
                    if check_fn and not check_fn(spec):
                        result["status"] = "CONFIRMED_FIXED"
                        result["evidence"] = f"Pod '{pod}' no longer has the vulnerable configuration"
                    elif check_fn:
                        result["status"] = "STILL_PRESENT"
                        result["evidence"] = f"Pod '{pod}' still has the vulnerable configuration"

        results.append(result)
    return results


def _extract_sa_name(finding):
    """Extract service account name from a finding."""
    msg = finding.get("message", "")
    match = re.search(r"SA '([^']+)'|service account '([^']+)'|via role '([^']+)'", msg, re.IGNORECASE)
    if match:
        return match.group(1) or match.group(2) or match.group(3)
    return None
