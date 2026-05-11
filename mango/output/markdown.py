"""Structured markdown report formatter for offline and file output."""

import re
from collections import defaultdict

from mango.compliance import COMPLIANCE_MAP
from mango.constants import SARIF_RULE_NAMES, SEVERITY_ORDER
from mango.exploitability import ATTACKER_PERSPECTIVES, EXPLOITABILITY_MAP
from mango.findings import FINDING_DETAILS
from mango.output.classify import classify_finding, parse_finding_location
from mango.output.metadata import format_metadata_header


def format_full_report(
    scan_metadata,
    pod_security_findings,
    log_summary="",
    event_summary="",
    operator_info=None,
    target_brief_recon=None,
    namespace_info="",
    checked_patterns=None,
    verified_findings=None,
    attack_paths=None,
    full_output=False,
    checks_performed=None,
    active_recon_run=False,
    exploit_results=None,
    hypotheses=None,
    engagement=None,
    persistence_results=None,
    remediation_results=None,
    external_surface=None,
):
    """Assemble a complete structured markdown report from scan results.

    Report structure follows PTES (Penetration Testing Execution Standard):
    1. Metadata
    2. Scope & Methodology (up front, not in appendix)
    3. Executive Summary (leadership-readable)
    4. Operator Profile (if operator scan)
    5. Detailed Findings (engineering-level)
    6. Remediation Roadmap (prioritized fixes)
    7. Attack Paths / Exploit Results / Persistence Results
    8. Hypotheses / Target Brief
    9. Evidence Trail / Investigation Trail
    10. Appendix
    """
    sections = []

    sections.append("# Security Audit Report\n")

    if scan_metadata:
        from datetime import datetime

        scan_metadata.setdefault("scan_end", datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"))
        scan_metadata.setdefault("k8s_version", "unknown")
        scan_metadata.setdefault("node_count", "unknown")
        scan_metadata.setdefault("scope", namespace_info or "unknown")
        scan_metadata.setdefault("args", "")
        sections.append(format_metadata_header(scan_metadata))

    # Scope & Methodology up front (PTES standard)
    methodology = _build_methodology(
        pod_security_findings=pod_security_findings,
        log_summary=log_summary,
        event_summary=event_summary,
        operator_info=operator_info,
        target_brief_recon=target_brief_recon,
        verified_findings=verified_findings,
        attack_paths=attack_paths,
        active_recon_run=active_recon_run,
        exploit_results=exploit_results,
        persistence_results=persistence_results,
        remediation_results=remediation_results,
    )
    sections.append(_format_scope_and_methodology(scan_metadata or {}, methodology))

    if operator_info:
        from mango.scanners.operator import format_operator_report

        sections.append(format_operator_report(operator_info, full_output=full_output, markdown=True))

    structured = _structure_findings(pod_security_findings, log_summary)
    sections.append(_format_executive_summary(structured, log_summary, event_summary, operator_info=operator_info))
    sections.append(_format_exploitability_overview(structured))
    sections.append(_format_findings_section(structured, full_output))

    # Remediation roadmap (prioritized fixes for engineering)
    sections.append(_format_remediation_roadmap(structured))

    # Compliance mapping summary (for auditors)
    sections.append(_format_compliance_summary(structured))

    if verified_findings:
        sections.append(_format_verification_section(verified_findings))

    if attack_paths:
        sections.append(_format_attack_paths_section(attack_paths))

    if exploit_results:
        sections.append(_format_exploit_results_section(exploit_results))

    if persistence_results:
        sections.append(_format_persistence_section(persistence_results))

    if hypotheses:
        sections.append(_format_hypotheses_section(hypotheses))

    if log_summary and "sensitive" in log_summary.lower():
        sections.append(_format_log_section(log_summary))

    if event_summary and "---" in event_summary:
        sections.append(_format_event_section(event_summary))

    if target_brief_recon:
        from mango.scanners.recon import format_recon_report

        sections.append(
            format_recon_report(
                target_brief_recon,
                namespace_info,
                include_guidance=True,
                full_output=full_output,
                markdown=True,
            )
        )

    if remediation_results:
        sections.append(_format_remediation_section(remediation_results))

    if external_surface:
        from mango.scanners.external_surface import format_external_surface, format_for_tools

        sections.append(format_external_surface(external_surface))
        sections.append(format_for_tools(external_surface))

    if engagement:
        sections.append(engagement.format_investigation_trail())

    # Evidence trail goes in the appendix — valuable for audit but verbose
    from mango.evidence import get_collector

    collector = get_collector()
    evidence_text = collector.format_for_report() if collector.items else ""

    sections.append(_format_appendix(checked_patterns, methodology, full_output=full_output, structured=structured, evidence_trail=evidence_text))

    return "\n".join(sections)


def _structure_findings(pod_security_findings, log_summary=""):
    """Parse raw findings into structured objects grouped by rule ID."""
    sev_rank = {"INFO": 0, "LOW": 1, "MODERATE": 2, "IMPORTANT": 3, "CRITICAL": 4}
    grouped = defaultdict(lambda: {"severity": "", "resources": [], "messages": set()})

    if pod_security_findings:
        for severity, findings_list in pod_security_findings.items():
            for finding in findings_list:
                parsed = parse_finding_location(finding)
                if not parsed:
                    continue
                namespace, pod, container, message = parsed
                rule_id = classify_finding(message)
                group = grouped[rule_id]
                if not group["severity"] or sev_rank.get(severity, 0) > sev_rank.get(group["severity"], 0):
                    group["severity"] = severity
                resource = f"{namespace}/{pod}"
                if container:
                    resource += f" (container: {container})"
                group["resources"].append(resource)
                group["messages"].add(message)

    if log_summary:
        for line in log_summary.split("\n"):
            match = re.match(r"- Pod '([^']+)':\s*Matches\s*\[(.+)\]", line)
            if match:
                pod_ref = match.group(1)
                patterns = match.group(2)
                group = grouped["K8S-SEC-010"]
                group["severity"] = "CRITICAL"
                group["resources"].append(pod_ref)
                group["messages"].add(f"Sensitive patterns in logs: {patterns}")

    return dict(grouped)


def _format_scope_and_methodology(scan_metadata, methodology):
    """Render scope and methodology section (PTES Section 2 — up front, not appendix)."""
    lines = []
    lines.append("## Scope & Methodology\n")

    scope = scan_metadata.get("scope", "unknown")
    platform = scan_metadata.get("platform", "Kubernetes")
    platform_version = scan_metadata.get("platform_version", scan_metadata.get("k8s_version", "unknown"))
    managed_note = scan_metadata.get("managed_platform_note", "")

    lines.append("### Scope\n")
    lines.append(f"**Target:** {scope}  ")
    lines.append(f"**Platform:** {platform} {platform_version}  ")
    lines.append(f"**Nodes:** {scan_metadata.get('node_count', 'unknown')}  ")
    if managed_note:
        lines.append(f"**Note:** {managed_note}  ")
    lines.append("")

    lines.append("### Checks Performed\n")
    if methodology:
        for check in methodology:
            lines.append(f"- {check}")
    lines.append("")

    not_tested = [
        "Container image CVE scanning (requires Trivy/Grype)",
        "Runtime behavior monitoring (requires Falco/auditd)",
        "mTLS strict enforcement verification (requires service mesh configuration review)",
        "Sidecar injection bypass testing (requires PeerAuthentication/DestinationRule analysis)",
    ]
    lines.append("### Not Tested\n")
    lines.append("The following areas require external tools or manual testing:\n")
    for item in not_tested:
        lines.append(f"- {item}")
    lines.append("")

    return "\n".join(lines)


def _format_remediation_roadmap(structured):
    """Group findings into a prioritized remediation roadmap for engineering."""
    lines = []
    lines.append("## Remediation Roadmap\n")

    immediate = []
    short_term = []
    medium_term = []

    for rule_id, group in structured.items():
        details = FINDING_DETAILS.get(rule_id, {})
        title = details.get("title", SARIF_RULE_NAMES.get(rule_id, rule_id))
        remediation = details.get("remediation", "")
        count = len(group["resources"])
        entry = f"**{title}** — {remediation[:120]} [{rule_id}] ({count} resource(s))"

        if group["severity"] == "CRITICAL":
            immediate.append(entry)
        elif group["severity"] == "IMPORTANT":
            short_term.append(entry)
        elif group["severity"] in ("MODERATE", "LOW"):
            medium_term.append(entry)

    if not immediate and not short_term and not medium_term:
        lines.append("No findings requiring remediation.\n")
        return "\n".join(lines)

    if immediate:
        lines.append("### Immediate (Critical Risk)\n")
        for i, entry in enumerate(immediate, 1):
            lines.append(f"{i}. {entry}")
        lines.append("")

    if short_term:
        lines.append("### Short-Term (High Risk)\n")
        for i, entry in enumerate(short_term, 1):
            lines.append(f"{i}. {entry}")
        lines.append("")

    if medium_term:
        lines.append("### Medium-Term (Hardening)\n")
        for i, entry in enumerate(medium_term, 1):
            lines.append(f"{i}. {entry}")
        lines.append("")

    return "\n".join(lines)


def _format_executive_summary(structured, log_summary="", event_summary="", operator_info=None):
    """Generate a narrative executive summary from structured findings."""
    lines = []
    lines.append("## Executive Summary\n")

    severity_counts = defaultdict(int)
    for _rule_id, group in structured.items():
        severity_counts[group["severity"]] += len(group["resources"])

    total = sum(severity_counts.values())
    critical = severity_counts.get("CRITICAL", 0)
    high = severity_counts.get("IMPORTANT", 0)

    if critical > 0:
        risk_level = "Critical"
    elif high > 0:
        risk_level = "High"
    elif severity_counts.get("MODERATE", 0) > 0:
        risk_level = "Moderate"
    else:
        risk_level = "Low"

    lines.append(f"**Overall Risk Level: {risk_level}**\n")

    # Business risk context from operator profile
    profile = (operator_info or {}).get("operator_profile", {})
    if profile.get("business_impact"):
        lines.append(f"**Business Impact:** {profile['business_impact']}\n")

    lines.append(f"The security scan identified **{total} findings** across the target environment:\n")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in ["CRITICAL", "IMPORTANT", "MODERATE", "LOW", "INFO"]:
        count = severity_counts.get(sev, 0)
        if count > 0:
            lines.append(f"| {sev} | {count} |")
    lines.append("")

    top_findings = sorted(
        structured.items(),
        key=lambda x: (
            SEVERITY_ORDER.index(x[1]["severity"]) if x[1]["severity"] in SEVERITY_ORDER else -1,
            len(x[1]["resources"]),
        ),
        reverse=True,
    )[:5]

    if top_findings:
        lines.append("**Key findings requiring immediate attention:**\n")
        for rule_id, group in top_findings:
            if group["severity"] not in ("CRITICAL", "IMPORTANT"):
                continue
            details = FINDING_DETAILS.get(rule_id, {})
            title = details.get("title", SARIF_RULE_NAMES.get(rule_id, rule_id))
            lines.append(f"- **{group['severity']}** — {title} ({len(group['resources'])} affected resource(s))")
        lines.append("")

    if log_summary and "sensitive" in log_summary.lower():
        lines.append(
            "**Log Scan Alert:** Sensitive patterns (credentials, API keys) were detected in pod logs. See Log Scan Results section.\n"
        )

    if event_summary and "BackOff" in event_summary:
        lines.append(
            "**Cluster Events:** Warning events detected including pod restart loops. See Event Analysis section.\n"
        )

    return "\n".join(lines)


def _format_exploitability_overview(structured):
    """Render exploitability overview table grouped by attacker perspective."""
    lines = []
    lines.append("## Exploitability Overview\n")
    lines.append("Which findings are exploitable from each attacker position:\n")

    perspective_counts = {}
    for persp_id in ATTACKER_PERSPECTIVES:
        perspective_counts[persp_id] = {"total": 0, "CRITICAL": 0, "IMPORTANT": 0, "MODERATE": 0, "LOW": 0}

    for rule_id, group in structured.items():
        exploit = EXPLOITABILITY_MAP.get(rule_id)
        if not exploit:
            continue
        severity = group["severity"]
        for persp in exploit["perspectives"]:
            if persp in perspective_counts:
                perspective_counts[persp]["total"] += 1
                if severity in perspective_counts[persp]:
                    perspective_counts[persp][severity] += 1

    lines.append("| Attacker Position | Findings | Critical | Important | Moderate | Low |")
    lines.append("|-------------------|----------|----------|-----------|----------|-----|")
    for persp_id, persp_info in ATTACKER_PERSPECTIVES.items():
        c = perspective_counts[persp_id]
        if c["total"] == 0:
            continue
        lines.append(
            f"| {persp_info['label']} | {c['total']} | {c['CRITICAL']} | {c['IMPORTANT']} | {c['MODERATE']} | {c['LOW']} |"
        )

    lines.append("")
    return "\n".join(lines)


def _format_findings_section(structured, full_output=False):
    """Render all findings grouped by rule ID with full detail."""
    lines = []
    lines.append("## Detailed Findings\n")

    sorted_findings = sorted(
        structured.items(),
        key=lambda x: (
            -(SEVERITY_ORDER.index(x[1]["severity"]) if x[1]["severity"] in SEVERITY_ORDER else -1),
            x[0],
        ),
    )

    for rule_id, group in sorted_findings:
        details = FINDING_DETAILS.get(rule_id, {})
        title = details.get("title", SARIF_RULE_NAMES.get(rule_id, rule_id))
        severity = group["severity"]

        lines.append("---\n")
        lines.append(f"### {title}\n")
        lines.append(f"- **Severity:** {severity}")
        lines.append(f"- **Rule:** {rule_id}")

        description = details.get("description", "")
        if description:
            lines.append(f"- **Description:** {description}")

        lines.append(f"\n**Affected Resources ({len(group['resources'])}):**\n")
        resource_limit = len(group["resources"]) if full_output else 10
        for resource in group["resources"][:resource_limit]:
            lines.append(f"- `{resource}`")
        if not full_output and len(group["resources"]) > 10:
            lines.append(f"- *... and {len(group['resources']) - 10} more*")
        lines.append("")

        attack = details.get("attack", "")
        if attack:
            lines.append("**Attack Scenario:**\n")
            for step in attack.split("\n"):
                lines.append(step)
            lines.append("")

        remediation = details.get("remediation", "")
        if remediation:
            lines.append(f"**Remediation:** {remediation}\n")

        yaml_insecure = details.get("yaml_insecure", "")
        yaml_secure = details.get("yaml_secure", "")
        if yaml_insecure and yaml_secure:
            lines.append("**Insecure Configuration:**\n")
            lines.append("```yaml")
            lines.append(yaml_insecure)
            lines.append("```\n")
            lines.append("**Secure Configuration:**\n")
            lines.append("```yaml")
            lines.append(yaml_secure)
            lines.append("```\n")
        elif yaml_secure:
            lines.append("**Recommended Configuration:**\n")
            lines.append("```yaml")
            lines.append(yaml_secure)
            lines.append("```\n")

        compliance = COMPLIANCE_MAP.get(rule_id, {})
        if compliance:
            refs = []
            if compliance.get("cis_benchmark"):
                refs.append(f"CIS: {compliance['cis_benchmark'][0]}")
            if compliance.get("fedramp"):
                refs.append(f"FedRAMP: {compliance['fedramp'][0]}")
            if compliance.get("nist_800_53"):
                refs.append(f"NIST 800-53: {compliance['nist_800_53'][0]}")
            if compliance.get("pci_dss"):
                refs.append(f"PCI DSS: {compliance['pci_dss'][0]}")
            if compliance.get("hipaa"):
                refs.append(f"HIPAA: {compliance['hipaa'][0]}")
            if compliance.get("soc2"):
                refs.append(f"SOC 2: {compliance['soc2'][0]}")
            if refs:
                lines.append(f"**Compliance:** {' | '.join(refs)}\n")

        exploit = EXPLOITABILITY_MAP.get(rule_id)
        if exploit:
            persp_labels = [ATTACKER_PERSPECTIVES[p]["label"] for p in exploit["perspectives"] if p in ATTACKER_PERSPECTIVES]
            if persp_labels:
                lines.append(f"**Exploitability:** {', '.join(persp_labels)} | Prerequisite: {exploit['prerequisite']}")
            if exploit.get("pentester_note"):
                lines.append(f"**Pentester Note:** {exploit['pentester_note']}\n")

    return "\n".join(lines)


def _format_compliance_summary(structured):
    """Render compliance framework mapping summary for auditors."""
    lines = []

    framework_findings = {
        "CIS Kubernetes Benchmark": defaultdict(list),
        "NIST 800-53": defaultdict(list),
        "FedRAMP": defaultdict(list),
        "NSA/CISA": defaultdict(list),
        "PCI DSS 4.0": defaultdict(list),
        "HIPAA": defaultdict(list),
        "SOC 2": defaultdict(list),
    }

    for rule_id, group in structured.items():
        compliance = COMPLIANCE_MAP.get(rule_id, {})
        title = FINDING_DETAILS.get(rule_id, {}).get("title", SARIF_RULE_NAMES.get(rule_id, rule_id))

        for ref in compliance.get("cis_benchmark", []):
            framework_findings["CIS Kubernetes Benchmark"][ref].append((rule_id, title, group["severity"]))
        for ref in compliance.get("nist_800_53", []):
            framework_findings["NIST 800-53"][ref].append((rule_id, title, group["severity"]))
        for ref in compliance.get("fedramp", []):
            framework_findings["FedRAMP"][ref].append((rule_id, title, group["severity"]))
        for ref in compliance.get("pci_dss", []):
            framework_findings["PCI DSS 4.0"][ref].append((rule_id, title, group["severity"]))
        for ref in compliance.get("hipaa", []):
            framework_findings["HIPAA"][ref].append((rule_id, title, group["severity"]))
        for ref in compliance.get("soc2", []):
            framework_findings["SOC 2"][ref].append((rule_id, title, group["severity"]))
        for ref in compliance.get("nsa_cisa", []):
            framework_findings["NSA/CISA"][ref].append((rule_id, title, group["severity"]))

    has_any = any(controls for controls in framework_findings.values())
    if not has_any:
        return ""

    lines.append("## Compliance Mapping\n")

    for framework, controls in framework_findings.items():
        if not controls:
            continue
        lines.append(f"### {framework}\n")
        lines.append("| Control | Findings | Severity |")
        lines.append("|---------|----------|----------|")
        for control, findings_list in sorted(controls.items()):
            finding_refs = ", ".join(f"{rid}" for rid, _, _ in findings_list)
            max_sev = max(
                (f[2] for f in findings_list),
                key=lambda s: SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else -1,
            )
            lines.append(f"| {control} | {finding_refs} | {max_sev} |")
        lines.append("")

    return "\n".join(lines)


def _format_verification_section(verified_findings):
    """Render verification results."""
    lines = []
    lines.append("## Verification Results\n")

    confirmed = [f for f in verified_findings if f.get("verification_status") == "CONFIRMED"]
    potential = [f for f in verified_findings if f.get("verification_status") == "POTENTIAL"]

    lines.append(f"**{len(confirmed)} CONFIRMED** | **{len(potential)} POTENTIAL**\n")

    if confirmed:
        lines.append("### Confirmed Findings\n")
        for f in confirmed:
            lines.append(
                f"- **{f.get('rule_id', '?')}** {f.get('message', '')[:80]} — {f.get('verification_evidence', '')}"
            )
        lines.append("")

    return "\n".join(lines)


def _format_attack_paths_section(attack_paths):
    """Render attack path analysis with Mermaid flow diagrams."""
    lines = []
    lines.append("## Attack Paths\n")

    for path in attack_paths:
        lines.append(f"### {path.get('title', 'Unknown Path')}\n")
        lines.append(f"**Risk:** {path.get('risk', 'Unknown')}  ")
        lines.append(f"**Impact:** {path.get('impact', 'Unknown')}\n")

        steps = path.get("steps", [])
        if steps:
            diagram = _generate_attack_chain_diagram(path)
            if diagram:
                lines.append("```mermaid")
                lines.append(diagram)
                lines.append("```\n")

            lines.append("**Exploitation Steps:**\n")
            for i, step in enumerate(steps, 1):
                if isinstance(step, dict):
                    lines.append(f"{i}. {step.get('action', str(step))}")
                else:
                    lines.append(f"{i}. {step}")
            lines.append("")
        if path.get("evidence"):
            lines.append(f"**Evidence:** {', '.join(path['evidence'][:5])}\n")

    return "\n".join(lines)


def _generate_attack_chain_diagram(path):
    """Generate a Mermaid flow diagram for an attack path."""
    steps = path.get("steps", [])
    if len(steps) < 2:
        return ""

    lines = ["graph LR"]
    entry = path.get("entry_point", "Target")

    for i, step in enumerate(steps):
        action = step.get("action", str(step)) if isinstance(step, dict) else str(step)
        short = action[:40] + "..." if len(action) > 40 else action
        short = short.replace('"', "'")

        node_id = f"S{i}"
        if i == 0:
            lines.append(f'    {node_id}["{short}"]')
        elif i == len(steps) - 1:
            lines.append(f'    {node_id}[["{short}"]]')
        else:
            lines.append(f'    {node_id}["{short}"]')

        if i > 0:
            lines.append(f"    S{i - 1} --> {node_id}")

    return "\n".join(lines)


def _format_exploit_results_section(exploit_results):
    """Render exploit demonstration results."""
    lines = []
    lines.append("## Exploit Demonstration Results\n")

    confirmed = [r for r in exploit_results if r["success"]]
    unconfirmed = [r for r in exploit_results if not r["success"]]
    dry_runs = [r for r in exploit_results if any("DRY RUN" in e for e in r.get("evidence", []))]

    if dry_runs:
        lines.append(f"*Dry-run mode: {len(dry_runs)} demonstration(s) previewed without creating resources.*\n")
    if confirmed:
        lines.append(f"**{len(confirmed)} CONFIRMED EXPLOITABLE** | {len(unconfirmed)} unconfirmed\n")
    else:
        lines.append(f"{len(exploit_results)} demonstration(s) run, {len(confirmed)} confirmed.\n")

    for r in exploit_results:
        status = (
            "CONFIRMED"
            if r["success"]
            else "DRY RUN"
            if any("DRY RUN" in e for e in r.get("evidence", []))
            else "UNCONFIRMED"
        )
        lines.append(f"### {r.get('crd_kind', '?')}: {r['field_tested']}={r['field_value']}")
        lines.append(f"**Status:** {status}  ")
        lines.append(f"**Operator SA:** {r.get('operator_sa', '?')}  ")
        lines.append(f"**Namespace:** {r.get('namespace', '?')}\n")

        # Reconciliation chain as numbered steps
        narrative = r.get("behavior", {}).get("reconciliation_narrative", "") or r.get("chain", "")
        if narrative and " -> " in narrative:
            lines.append("**Reconciliation Chain:**\n")
            for i, step in enumerate(narrative.split(" -> "), 1):
                lines.append(f"{i}. {step.strip()}")
            lines.append("")
        elif r.get("chain"):
            lines.append(f"**Chain:** {r['chain']}\n")

        # Webhook validation results
        webhook_results = r.get("webhook_results", [])
        if webhook_results:
            lines.append("**Webhook Validation:**\n")
            lines.append("| Field | Value | Blocked | Result |")
            lines.append("|-------|-------|---------|--------|")
            for wr in webhook_results:
                blocked_str = "BLOCKED" if wr.get("blocked") else "NOT BLOCKED"
                lines.append(f"| {wr['field']} | {wr['value']} | {blocked_str} | {wr.get('message', '')} |")
            lines.append("")

        # Pod security context
        sec_ctx = r.get("security_context", {})
        if sec_ctx and any(sec_ctx.get(k) for k in ["privileged", "host_network", "host_pid", "host_paths"]):
            lines.append("**Created Pod Security Context:**\n")
            lines.append("```yaml")
            if sec_ctx.get("privileged"):
                lines.append("privileged: true")
            if sec_ctx.get("host_network"):
                lines.append("hostNetwork: true")
            if sec_ctx.get("host_pid"):
                lines.append("hostPID: true")
            if sec_ctx.get("run_as_user") is not None:
                lines.append(f"runAsUser: {sec_ctx['run_as_user']}")
            if sec_ctx.get("capabilities_add"):
                lines.append(f"capabilities.add: {sec_ctx['capabilities_add']}")
            if sec_ctx.get("host_paths"):
                lines.append(f"hostPaths: {sec_ctx['host_paths']}")
            if sec_ctx.get("service_account"):
                lines.append(f"serviceAccount: {sec_ctx['service_account']}")
            if sec_ctx.get("image"):
                lines.append(f"image: {sec_ctx['image']}")
            if sec_ctx.get("node_name"):
                lines.append(f"node: {sec_ctx['node_name']}")
            lines.append("```\n")

        if r.get("evidence"):
            lines.append("**Evidence:**\n")
            for e in r["evidence"]:
                lines.append(f"- {e}")
            lines.append("")

    return "\n".join(lines)


def _format_persistence_section(persistence_results):
    """Render persistence mechanism test results."""
    lines = []
    lines.append("## Persistence Mechanism Testing\n")

    s = persistence_results.get("summary", {})
    possible = s.get("persistence_possible", 0)
    total = s.get("total_checks", 0)

    if possible:
        lines.append(f"**{possible}/{total} persistence mechanism(s) available to attacker**\n")
    else:
        lines.append(f"All {total} persistence mechanisms mitigated.\n")

    lines.append("| Mechanism | SA | Can Persist | Severity |")
    lines.append("|-----------|-----|-------------|----------|")
    for check in persistence_results.get("persistence_checks", []):
        persist_str = "YES" if check["can_persist"] else "No"
        lines.append(f"| {check['mechanism']} | {check['sa']} | {persist_str} | {check['severity']} |")
    lines.append("")

    for check in persistence_results.get("persistence_checks", []):
        if check.get("evidence"):
            lines.append(f"**{check['mechanism']}:**\n")
            for e in check["evidence"]:
                lines.append(f"- {e}")
            lines.append("")

    return "\n".join(lines)


def _format_remediation_section(remediation_results):
    """Render baseline comparison showing remediation progress."""
    lines = []
    lines.append("## Remediation Validation\n")

    s = remediation_results.get("summary", {})
    baseline_date = remediation_results.get("baseline_date", "unknown")
    lines.append(f"Compared against baseline from {baseline_date}.\n")

    fixed = s.get("fixed_count", 0)
    new = s.get("new_count", 0)
    unchanged = s.get("unchanged_count", 0)
    lines.append(f"**{fixed} fixed** | **{new} new** | **{unchanged} unchanged**\n")

    fixed_sev = s.get("by_severity", {}).get("fixed", {})
    if fixed_sev:
        sev_parts = [f"{count} {sev}" for sev, count in sorted(fixed_sev.items())]
        lines.append(f"Fixed by severity: {', '.join(sev_parts)}\n")

    new_sev = s.get("by_severity", {}).get("new", {})
    if new_sev:
        sev_parts = [f"{count} {sev}" for sev, count in sorted(new_sev.items())]
        lines.append(f"New by severity: {', '.join(sev_parts)}\n")

    comp = remediation_results.get("comparison", {})
    if comp.get("fixed"):
        lines.append("### Fixed Findings\n")
        lines.append("| Rule | Severity | Description |")
        lines.append("|------|----------|-------------|")
        for f in comp["fixed"][:20]:
            msg = f.get("message", f.get("check_type", ""))[:80]
            lines.append(f"| {f.get('rule_id', '?')} | {f.get('severity', '?')} | {msg} |")
        lines.append("")

    if comp.get("new"):
        lines.append("### New Findings\n")
        lines.append("| Rule | Severity | Description |")
        lines.append("|------|----------|-------------|")
        for f in comp["new"][:20]:
            msg = f.get("message", f.get("check_type", ""))[:80]
            lines.append(f"| {f.get('rule_id', '?')} | {f.get('severity', '?')} | {msg} |")
        lines.append("")

    reverification = remediation_results.get("reverification", [])
    verified_items = [r for r in reverification if r.get("status") != "NOT_VERIFIED"]
    if verified_items:
        lines.append("### Fix Verification\n")
        lines.append("| Rule | Status | Evidence |")
        lines.append("|------|--------|----------|")
        for r in verified_items:
            status_str = "FIXED" if r["status"] == "CONFIRMED_FIXED" else "STILL PRESENT"
            lines.append(f"| {r['rule_id']} | {status_str} | {r.get('evidence', '')} |")
        lines.append("")

    return "\n".join(lines)


def _format_hypotheses_section(hypotheses):
    """Render investigation hypotheses for the report."""
    lines = []
    lines.append("## Investigation Hypotheses\n")
    lines.append("The following attack scenarios were identified from scan findings, ranked by realistic impact.\n")

    for h in hypotheses:
        priority_label = {1: "INVESTIGATE FIRST", 2: "HIGH VALUE", 3: "WORTH TESTING"}.get(h["priority"], "REVIEW")
        lines.append(f"### [{priority_label}] {h['name']}")
        lines.append(f"**Impact:** {h['realistic_impact']}  ")
        lines.append(f"**Why:** {h['description']}\n")
        lines.append("**Recommended actions:**\n")
        for i, action in enumerate(h["test_actions"], 1):
            lines.append(f"{i}. {action}")
        lines.append("")

    return "\n".join(lines)


def _format_log_section(log_summary):
    """Parse raw log summary into markdown."""
    lines = []
    lines.append("## Log Scan Results\n")

    entries = []
    for line in log_summary.split("\n"):
        match = re.match(r"- Pod '([^']+)':\s*Matches\s*\[(.+)\]", line)
        if match:
            entries.append((match.group(1), match.group(2)))

    if entries:
        lines.append("| Pod | Matched Patterns |")
        lines.append("|-----|------------------|")
        for pod, patterns in entries:
            lines.append(f"| `{pod}` | {patterns} |")
        lines.append("")
        lines.append("*Raw log data was not transmitted. Only pattern match metadata is included.*\n")
    else:
        lines.append("No sensitive patterns detected in pod logs.\n")

    return "\n".join(lines)


def _format_event_section(event_summary):
    """Parse raw event summary into markdown."""
    lines = []
    lines.append("## Cluster Event Analysis\n")

    for line in event_summary.split("\n"):
        line = line.strip()
        if not line or line.startswith("---"):
            continue
        if line.startswith("The following"):
            lines.append(f"{line}\n")
        elif line.startswith("- ["):
            match = re.match(r"- \[(\w+)\] (\w+)/(.+): (.+)", line)
            if match:
                lines.append(f"- **{match.group(1)}** on `{match.group(2)}/{match.group(3)}`: {match.group(4)}")
            else:
                lines.append(line)
        elif line.startswith("- "):
            lines.append(line)
        elif line.startswith("Recent Sample"):
            lines.append(f"\n**{line}**\n")
        else:
            lines.append(line)

    lines.append("")
    return "\n".join(lines)


def _build_methodology(
    pod_security_findings=None,
    log_summary="",
    event_summary="",
    operator_info=None,
    target_brief_recon=None,
    verified_findings=None,
    attack_paths=None,
    active_recon_run=False,
    exploit_results=None,
    persistence_results=None,
    remediation_results=None,
):
    """Build a list of checks that were actually performed."""
    checks = []

    has_pod_findings = pod_security_findings and any(pod_security_findings.values())
    if has_pod_findings:
        checks.append(
            "Pod security scan (privileged containers, host namespace access, root user, privilege escalation, capabilities, read-only filesystem, image security, resource limits, probes, secrets in environment variables, hostPath mounts, service account configuration, AppArmor/SELinux/seccomp profiles)"
        )
        checks.append(
            "RBAC analysis (cluster-admin bindings, wildcard roles, escalation verbs, service account permissions)"
        )
        checks.append("NetworkPolicy coverage analysis")
        checks.append("OpenShift SCC usage analysis")

    if log_summary and ("sensitive" in log_summary.lower() or "Pod '" in log_summary):
        checks.append("Pod log scanning for sensitive patterns (API keys, passwords, private keys, tokens)")
    elif log_summary:
        checks.append("Pod log scanning (no sensitive patterns detected)")

    if event_summary and "---" in event_summary:
        checks.append("Cluster event analysis (Warning events)")

    if operator_info:
        checks.append(
            "Operator discovery and blast radius assessment (RBAC mapping, CRD ownership, webhook registration, namespace access, supply chain, availability)"
        )

    if target_brief_recon:
        checks.append(
            "Penetration testing reconnaissance (exposed services, routes/ingresses, service accounts, secrets, technology detection)"
        )

    if verified_findings:
        confirmed = sum(1 for f in verified_findings if f.get("verification_status") == "CONFIRMED")
        checks.append(f"Finding verification ({confirmed} confirmed, {len(verified_findings) - confirmed} potential)")

    if attack_paths:
        checks.append(f"Attack path analysis ({len(attack_paths)} paths identified)")

    if active_recon_run:
        checks.append(
            "Active reconnaissance (ephemeral pod deployment: metadata service probe, SA token test, egress test, kubelet API probe, cross-namespace access, TLS validation, plaintext service detection, undeclared port scan)"
        )

    if exploit_results:
        confirmed = sum(1 for r in exploit_results if r.get("success"))
        dry_runs = sum(1 for r in exploit_results if any("DRY RUN" in e for e in r.get("evidence", [])))
        has_webhooks = any(r.get("webhook_results") for r in exploit_results)
        if dry_runs:
            checks.append(f"Exploit demonstration dry-run ({len(exploit_results)} tests previewed)")
        else:
            desc = f"Exploit demonstration ({confirmed} confirmed, {len(exploit_results) - confirmed} unconfirmed)"
            if has_webhooks:
                desc += " with webhook effectiveness testing"
            checks.append(desc)

    if persistence_results:
        s = persistence_results.get("summary", {})
        checks.append(
            f"Persistence mechanism testing ({s.get('persistence_possible', 0)} of "
            f"{s.get('total_checks', 0)} mechanisms available to attacker)"
        )

    if remediation_results:
        s = remediation_results.get("summary", {})
        checks.append(
            f"Remediation validation ({s.get('fixed_count', 0)} fixed, "
            f"{s.get('new_count', 0)} new, {s.get('unchanged_count', 0)} unchanged)"
        )

    if not checks:
        checks.append("No checks were performed")

    return checks


def _format_appendix(checked_patterns=None, methodology=None, full_output=False, structured=None, evidence_trail=""):
    """Render appendix with optional posture summary and log scan coverage."""
    lines = []
    lines.append("## Appendix\n")

    if full_output and structured is not None:
        lines.append("### Security Posture Summary\n")
        lines.append("| Check Category | Result |")
        lines.append("|----------------|--------|")
        sev_by_category = defaultdict(lambda: {"total": 0, "detail": ""})
        for rule_id, group in structured.items():
            cat = SARIF_RULE_NAMES.get(rule_id, rule_id)
            count = len(group["resources"])
            sev_by_category[cat]["total"] += count
            sev_by_category[cat]["detail"] = group["severity"]
        if sev_by_category:
            for cat, info in sorted(sev_by_category.items()):
                lines.append(f"| {cat} | {info['total']} finding(s) ({info['detail']}) |")
        else:
            lines.append("| All checks | No findings |")
        lines.append("")

    if checked_patterns:
        lines.append("### Log Scan Coverage\n")
        lines.append("The following patterns were checked in pod logs:\n")
        for pattern in checked_patterns:
            lines.append(f"- {pattern}")
        lines.append("")

    if evidence_trail:
        lines.append(evidence_trail)

    lines.append("### Disclaimer\n")
    lines.append(
        "*This assessment covers Kubernetes/OpenShift configuration, RBAC, network policies, pod security, operator exploitation, and persistence mechanisms. Exposed credentials and cloud service connections are identified but not validated against external services. Container image CVE scanning and runtime behavior monitoring require additional tools (Trivy, Falco).*\n"
    )

    return "\n".join(lines)
