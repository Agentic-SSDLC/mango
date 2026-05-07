"""Compliance framework mapping and context builder."""

from kubectl_recon.constants import COMPLIANCE_MAP, COMPLIANCE_REFERENCE, SARIF_RULE_NAMES
from kubectl_recon.output.classify import classify_finding


def get_compliance_context(control_id):
    """Look up a compliance control and return its reference info, or None."""
    ref = COMPLIANCE_REFERENCE.get(control_id)
    if ref:
        return ref
    base_id = control_id.split("(")[0] if "(" in control_id else control_id
    return COMPLIANCE_REFERENCE.get(base_id)


SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def build_compliance_context(findings=None):
    """Build a compliance reference block for AI prompts from COMPLIANCE_MAP and COMPLIANCE_REFERENCE."""
    lines = [
        "### Compliance Framework Reference",
        "",
        "When justifying remediation, cite the specific compliance controls violated.",
        "Use the control ID, title, and framework. Include the documentation URL for auditor reference.",
        "",
    ]

    relevant_rules = set()
    if findings:
        for severity, finding_list in findings.items():
            for finding in finding_list:
                rule_id = classify_finding(finding)
                if rule_id != "K8S-SEC-999":
                    relevant_rules.add(rule_id)

    rules_to_show = relevant_rules if relevant_rules else set(COMPLIANCE_MAP.keys())

    for rule_id in sorted(rules_to_show):
        compliance = COMPLIANCE_MAP.get(rule_id, {})
        rule_name = SARIF_RULE_NAMES.get(rule_id, rule_id)
        lines.append(f"**{rule_id} ({rule_name}):**")
        for framework, controls in compliance.items():
            if controls:
                lines.append(f"  - {framework}: {'; '.join(controls)}")
        ctrl_refs = []
        for ctrl_list in compliance.values():
            for ctrl_str in ctrl_list:
                ctrl_id = ctrl_str.split(" - ")[0].split(" [")[0].strip()
                ref = get_compliance_context(ctrl_id)
                if ref and ref["url"] not in [r.get("url") for r in ctrl_refs]:
                    ctrl_refs.append(ref)
        for ref in ctrl_refs[:3]:
            lines.append(f"    Ref: {ref['title']} — {ref['url']}")
        lines.append("")

    return "\n".join(lines)


