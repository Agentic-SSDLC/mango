"""JSON output conversion and writing."""

import json
import re
import sys
from datetime import datetime

from kubectl_recon.analysis.attack_paths import build_attack_paths
from kubectl_recon.analysis.verify import verify_findings
from kubectl_recon.compliance import COMPLIANCE_MAP, get_compliance_context
from kubectl_recon.constants import SARIF_RULE_NAMES
from kubectl_recon.exploitability import EXPLOITABILITY_MAP
from kubectl_recon.output.classify import classify_finding, parse_finding_location


def convert_to_json(pod_security_findings, log_summary, namespace_info, scan_metadata=None):
    """Convert findings to a flat JSON structure for agentic consumption."""
    findings = []

    if pod_security_findings:
        for severity, findings_list in pod_security_findings.items():
            for finding in findings_list:
                parsed = parse_finding_location(finding)
                if not parsed:
                    continue
                namespace, pod, container, message = parsed
                rule_id = classify_finding(message)
                entry = {
                    "severity": severity,
                    "rule_id": rule_id,
                    "check_type": SARIF_RULE_NAMES.get(rule_id, "Unknown"),
                    "namespace": namespace,
                    "pod": pod,
                    "message": message,
                }
                if container:
                    entry["container"] = container
                if rule_id in COMPLIANCE_MAP:
                    entry["compliance"] = COMPLIANCE_MAP[rule_id]
                    controls = []
                    for ctrl_list in COMPLIANCE_MAP[rule_id].values():
                        for ctrl_str in ctrl_list:
                            ctrl_id = ctrl_str.split(" - ")[0].split(" [")[0].strip()
                            ref = get_compliance_context(ctrl_id)
                            if ref:
                                controls.append(ref)
                    if controls:
                        seen = set()
                        entry["compliance_details"] = [
                            c for c in controls if c["title"] not in seen and not seen.add(c["title"])
                        ]
                if rule_id in EXPLOITABILITY_MAP:
                    entry["exploitability"] = EXPLOITABILITY_MAP[rule_id]
                findings.append(entry)

    if log_summary:
        for line in log_summary.split("\n"):
            match = re.match(r"- Pod '([^']+)':\s*Matches\s*\[(.+)\]", line)
            if match:
                pod_ref = match.group(1)
                patterns = match.group(2)
                namespace = "unknown"
                pod = pod_ref
                if "/" in pod_ref:
                    namespace, pod = pod_ref.split("/", 1)
                findings.append(
                    {
                        "severity": "CRITICAL",
                        "rule_id": "K8S-SEC-010",
                        "check_type": "LogSecretExposure",
                        "namespace": namespace,
                        "pod": pod,
                        "message": f"Sensitive patterns detected in logs: {patterns}",
                        "compliance": COMPLIANCE_MAP.get("K8S-SEC-010", {}),
                    }
                )

    by_severity = {}
    for f in findings:
        by_severity[f["severity"]] = by_severity.get(f["severity"], 0) + 1

    return {
        "metadata": scan_metadata or {},
        "namespace": namespace_info,
        "summary": {
            "total": len(findings),
            "by_severity": by_severity,
        },
        "findings": findings,
    }


def write_json_output(args, pod_security_findings, log_summary, namespace_info, scan_metadata):
    """Write JSON output to file or stdout."""
    scan_metadata["scan_end"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
    json_data = convert_to_json(pod_security_findings, log_summary, namespace_info, scan_metadata)

    if hasattr(args, "verify") and args.verify and json_data.get("findings"):
        json_data["findings"] = verify_findings(json_data["findings"])
        confirmed = sum(1 for f in json_data["findings"] if f.get("verification_status") == "CONFIRMED")
        json_data["verification_summary"] = {
            "confirmed": confirmed,
            "potential": len(json_data["findings"]) - confirmed,
            "total": len(json_data["findings"]),
        }

    if hasattr(args, "attack_paths") and args.attack_paths and json_data.get("findings"):
        paths = build_attack_paths(json_data["findings"])
        json_data["attack_paths"] = paths
        if paths:
            print(f"🎯 {len(paths)} attack path(s) identified", file=sys.stderr)

    if args.json_output_file:
        try:
            with open(args.json_output_file, "w") as f:
                json.dump(json_data, f, indent=2)
            print(f"✅ JSON report saved to: {args.json_output_file}", file=sys.stderr)
            print(f"   Total findings: {json_data['summary']['total']}", file=sys.stderr)
        except OSError as e:
            print(f"❌ Error saving JSON file: {e}", file=sys.stderr)
    else:
        print(json.dumps(json_data, indent=2))
