"""Finding enhancement and policy checking."""

from kubectl_recon.compliance import COMPLIANCE_MAP, get_compliance_context
from kubectl_recon.constants import SEVERITY_ORDER
from kubectl_recon.findings import FINDING_EXPLANATIONS
from kubectl_recon.output.classify import classify_finding


def enhance_offline_findings(findings, verbose=False):
    """
    Enhances offline findings with explanations, attack scenarios, and remediation.
    Returns enhanced summary text.
    """
    if not any(findings.values()):
        return ""

    enhanced = "\n--- DETAILED FINDING EXPLANATIONS ---\n\n"

    # Track which explanations we've shown to avoid repetition
    shown_explanations = set()

    for severity in ["CRITICAL", "IMPORTANT"]:
        if not findings.get(severity):
            continue

        enhanced += f"\n### {severity} Severity Issues\n\n"

        for finding in findings[severity]:
            enhanced += f"{finding}\n"

            # Try to match finding to explanation
            explanation_key = None
            if "PRIVILEGED" in finding.upper():
                explanation_key = "privileged"
            elif "HOST NETWORK" in finding.upper():
                explanation_key = "hostNetwork"
            elif "HOST PID" in finding.upper():
                explanation_key = "hostPID"
            elif "HOST IPC" in finding.upper():
                explanation_key = "hostIPC"
            elif "ROOT (UID 0)" in finding:
                explanation_key = "runAsRoot"
            elif "PRIVILEGE ESCALATION" in finding.upper():
                explanation_key = "allowPrivilegeEscalation"
            elif "DOCKER.SOCK" in finding.upper() or "CRIO.SOCK" in finding.upper():
                explanation_key = "dockerSocket"
            elif "HOST PATH" in finding.upper() or "SENSITIVE HOST PATH" in finding.upper():
                explanation_key = "hostPath"

            if explanation_key and explanation_key not in shown_explanations and verbose:
                exp = FINDING_EXPLANATIONS.get(explanation_key, {})
                if exp:
                    enhanced += f"  ℹ️  Why this matters: {exp['why']}\n"
                    enhanced += f"  💥 Potential impact: {exp['impact']}\n"
                    enhanced += f"  🎯 Attack technique: {exp['attack']}\n"
                    enhanced += f"  ✅ Quick fix: {exp['fix']}\n"

                    rule_id = classify_finding(finding)
                    compliance = COMPLIANCE_MAP.get(rule_id, {})
                    ctrl_refs = []
                    for ctrl_list in compliance.values():
                        for ctrl_str in ctrl_list:
                            ctrl_id = ctrl_str.split(" - ")[0].split(" [")[0].strip()
                            ref = get_compliance_context(ctrl_id)
                            if ref and ref["title"] not in [r["title"] for r in ctrl_refs]:
                                ctrl_refs.append(ref)
                    if ctrl_refs:
                        enhanced += "  📋 Compliance:\n"
                        for ref in ctrl_refs[:4]:
                            enhanced += f"     - {ref['framework']}: {ref['title']} ({ref['url']})\n"

                    shown_explanations.add(explanation_key)
            enhanced += "\n"

    # Add remediation checklist
    if verbose:
        enhanced += "\n--- IMMEDIATE REMEDIATION CHECKLIST ---\n\n"

        critical_count = len(findings.get("CRITICAL", []))
        high_count = len(findings.get("IMPORTANT", []))

        if critical_count > 0:
            enhanced += f"🚨 URGENT: {critical_count} CRITICAL issues found\n\n"
            enhanced += "Priority 1 (This Week):\n"
            enhanced += "  [ ] Remove all privileged: true containers\n"
            enhanced += "  [ ] Unmount container runtime sockets (/var/run/docker.sock)\n"
            enhanced += "  [ ] Remove hostNetwork, hostPID, hostIPC usage\n"
            enhanced += "  [ ] Unmount sensitive host paths (/, /etc, /var, /proc, /sys)\n\n"

        if high_count > 0:
            enhanced += f"⚠️  IMPORTANT: {high_count} HIGH severity issues found\n\n"
            enhanced += "Priority 2 (This Month):\n"
            enhanced += "  [ ] Set runAsNonRoot: true on all pods\n"
            enhanced += "  [ ] Set allowPrivilegeEscalation: false\n"
            enhanced += "  [ ] Drop all capabilities, add only required ones\n"
            enhanced += "  [ ] Pin all images by digest (not :latest)\n\n"

        enhanced += "Long-term improvements:\n"
        enhanced += "  [ ] Implement Pod Security Standards (restricted profile)\n"
        enhanced += "  [ ] Add resource limits to all containers\n"
        enhanced += "  [ ] Enable readOnlyRootFilesystem where possible\n"
        enhanced += "  [ ] Deploy admission controller (OPA/Gatekeeper)\n"
        enhanced += "  [ ] Add security profiles (seccomp, AppArmor)\n"

    return enhanced


def check_fail_on_policy(threshold, pod_security_findings, log_summary=None):
    """Check if findings exceed the --fail-on threshold. Returns (should_fail, message)."""
    threshold_idx = SEVERITY_ORDER.index(threshold)
    qualifying_severities = SEVERITY_ORDER[threshold_idx:]

    counts = {}
    for severity in qualifying_severities:
        count = len(pod_security_findings.get(severity, []))
        if count > 0:
            counts[severity] = count

    if log_summary and "Pod '" in str(log_summary):
        log_count = sum(1 for line in str(log_summary).split("\n") if line.startswith("- Pod"))
        if log_count > 0:
            counts["CRITICAL"] = counts.get("CRITICAL", 0) + log_count

    if counts:
        parts = [f"{c} {s}" for s, c in sorted(counts.items(), key=lambda x: SEVERITY_ORDER.index(x[0]), reverse=True)]
        return True, f"Policy violation (--fail-on {threshold}): {', '.join(parts)} finding(s)"
    return False, ""
