"""MCP server for mango — exposes OpenShift/Kubernetes security scanning as Claude tools."""

import json
import re
import subprocess
from collections import Counter
from datetime import datetime

from mcp.server.fastmcp import FastMCP

from mango.analysis.attack_paths import build_attack_paths
from mango.analysis.compliance import build_compliance_context
from mango.analysis.enhance import check_fail_on_policy
from mango.analysis.verify import verify_findings

# Import from the package
from mango.constants import OC, VERSION
from mango.output.json_output import convert_to_json
from mango.scanners.active import run_active_recon as _run_active_recon
from mango.scanners.events import get_event_summary as _get_event_summary
from mango.scanners.logs import scan_logs as _scan_logs
from mango.scanners.network import scan_network_policies as _scan_network_policies
from mango.scanners.network import scan_psa_labels as _scan_psa_labels
from mango.scanners.network import scan_scc_usage as _scan_scc_usage
from mango.scanners.operator import (
    assess_blast_radius,
    build_operator_profile,
    detect_rbac_drift,
    discover_operand_namespaces,
    discover_operator,
    discover_operator_crds,
    discover_operator_webhooks,
    format_operator_report,
    generate_operator_findings,
    get_csv_data,
    map_operator_rbac,
)
from mango.scanners.pods import scan_pod_security as _scan_pod_security
from mango.scanners.rbac import scan_rbac as _scan_rbac
from mango.scanners.recon import gather_recon_data as _gather_recon_data
from mango.scanners.resources import get_cluster_resources, get_namespaced_resources

mcp = FastMCP(
    name="mango",
    instructions=(
        "OpenShift and Kubernetes security scanner for penetration testing and FedRAMP compliance. "
        "When used as a Claude plugin, Claude provides AI-powered security analysis equivalent "
        "to a professional pentest deliverable — no Gemini API key needed. "
        "Start with analyze() for a full assessment with attack paths and compliance context. "
        "The response includes an analysis_framework that specifies the exact report structure "
        "and quality standards — follow it to produce a comprehensive security audit report. "
        "Then iterate: verify() to confirm high-risk findings, active_recon() to test from "
        "inside the cluster, scan_operator() for operator blast radius analysis. "
        "The final report should be indistinguishable from a senior pentester's deliverable: "
        "each finding with specific resource names, step-by-step attack scenarios, remediation "
        "YAML, and NIST 800-53/FedRAMP compliance references. "
        "Requires oc/kubectl configured with cluster access."
    ),
)


# --- Helpers ---


def _namespace_info(namespace: str | None, all_namespaces: bool) -> str:
    if all_namespaces:
        return "All namespaces (cluster-wide)"
    return f"Namespace: {namespace or 'default'}"


def _collect_metadata(namespace: str | None, all_namespaces: bool) -> dict:
    meta = {
        "scanner": "mango",
        "scanner_version": VERSION,
        "scan_start": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scope": _namespace_info(namespace, all_namespaces),
    }
    try:
        out = subprocess.check_output([OC, "version", "-o", "json"], stderr=subprocess.DEVNULL)
        sv = json.loads(out).get("serverVersion", {})
        meta["k8s_version"] = f"{sv.get('major', '?')}.{sv.get('minor', '?')}"
    except Exception:
        meta["k8s_version"] = "unknown"
    meta["platform"] = "Kubernetes"
    meta["platform_version"] = meta["k8s_version"]
    try:
        out = subprocess.check_output([OC, "get", "clusterversion", "version", "-o", "json"], stderr=subprocess.DEVNULL)
        ocp_version = json.loads(out).get("status", {}).get("desired", {}).get("version", "")
        if ocp_version:
            meta["platform"] = "OpenShift"
            meta["platform_version"] = ocp_version
    except Exception:
        pass
    try:
        out = subprocess.check_output([OC, "get", "nodes", "--no-headers"], stderr=subprocess.DEVNULL)
        meta["node_count"] = len([l for l in out.decode().strip().splitlines() if l.strip()])
    except Exception:
        meta["node_count"] = "unknown"
    return meta


def _finalize_metadata(meta: dict) -> dict:
    meta["scan_end"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
    return meta


def _make_error(tool_name: str, error: str, metadata: dict) -> str:
    return json.dumps(
        {
            "tool": tool_name,
            "metadata": _finalize_metadata(metadata),
            "error": error,
            "data": {},
            "warnings": [],
        },
        indent=2,
        default=str,
    )


def _make_envelope(tool_name: str, data: dict, metadata: dict, warnings: list) -> str:
    return json.dumps(
        {
            "tool": tool_name,
            "metadata": _finalize_metadata(metadata),
            "data": data,
            "warnings": [w for w in warnings if w],
        },
        indent=2,
        default=str,
    )


def _parse_log_exposures(summary: str) -> list[dict]:
    exposures = []
    for line in summary.split("\n"):
        match = re.match(r"- Pod '([^']+)':\s*Matches\s*\[(.+)\]", line)
        if match:
            pod_ref = match.group(1)
            patterns = [p.strip().strip("'\"") for p in match.group(2).split(",")]
            namespace = "unknown"
            pod = pod_ref
            if "/" in pod_ref:
                namespace, pod = pod_ref.split("/", 1)
            exposures.append(
                {
                    "namespace": namespace,
                    "pod": pod,
                    "matched_patterns": patterns,
                }
            )
    return exposures


# --- Tools ---


@mcp.tool()
def set_kubeconfig(
    kubeconfig_path: str,
) -> str:
    """Optionally override the kubeconfig file for all subsequent mango commands.

    This is completely optional. By default, mango uses whatever kubeconfig
    oc/kubectl would normally use (typically ~/.kube/config or the KUBECONFIG
    environment variable). You only need this if you want to explicitly point
    to a different kubeconfig file at runtime.

    Pass an empty string to revert to the default behavior.
    Does not modify any files — only affects this mango session.
    """
    from mango.client import get_cluster_context
    from mango.client import set_kubeconfig as _set_kubeconfig

    _set_kubeconfig(kubeconfig_path if kubeconfig_path else None)

    context = get_cluster_context()
    return json.dumps({
        "tool": "set_kubeconfig",
        "kubeconfig": kubeconfig_path or "(default)",
        "cluster": context,
    }, indent=2)


@mcp.tool()
def scan_pods(
    namespace: str | None = None,
    all_namespaces: bool = False,
    max_pods: int = 0,
) -> str:
    """Scan pod security configurations for misconfigurations and vulnerabilities.

    Checks 40+ security issues: privileged containers, host namespace access,
    dangerous capabilities, running as root, missing resource limits, secret
    exposure, image security, and more. Each finding includes severity and
    compliance framework references (CIS, NIST, NSA/CISA).
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    ns_info = _namespace_info(namespace, all_namespaces)
    warnings = []

    summary, findings, warning = _scan_pod_security(
        namespace=namespace,
        all_namespaces=all_namespaces,
        full_output=True,
        max_pods=max_pods,
    )
    if warning:
        warnings.append(warning)

    json_result = convert_to_json(findings, "", ns_info)

    data = {
        "summary": summary,
        "findings": json_result["findings"],
        "counts": json_result["summary"]["by_severity"],
        "total_findings": json_result["summary"]["total"],
    }

    return _make_envelope("scan_pods", data, metadata, warnings)


@mcp.tool()
def scan_logs(
    namespace: str | None = None,
    all_namespaces: bool = False,
    log_tail: int = 50,
    max_pods: int = 0,
) -> str:
    """Scan pod logs for leaked secrets, credentials, API keys, and tokens.

    Checks for AWS access keys, Google API keys, private key headers, and
    generic password/token patterns using regex. Only metadata about matches
    is returned — actual log content is never exposed.
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    warnings = []

    summary, checked_patterns, warning = _scan_logs(
        namespace=namespace,
        all_namespaces=all_namespaces,
        log_tail=log_tail,
        parallel_workers=10,
        max_pods=max_pods,
    )
    if warning:
        warnings.append(warning)

    exposures = _parse_log_exposures(summary)

    data = {
        "summary": summary,
        "checked_patterns": checked_patterns,
        "exposures": exposures,
        "total_exposures": len(exposures),
    }

    return _make_envelope("scan_logs", data, metadata, warnings)


@mcp.tool()
def check_events(
    namespace: str | None = None,
    all_namespaces: bool = False,
) -> str:
    """Check for OpenShift/Kubernetes warning events (CrashLoopBackOff, OOMKilled, etc.).

    Fetches active warning-type events and summarizes them by reason and
    involved object. Useful for identifying failing workloads and instability.
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    warnings = []

    summary, warning = _get_event_summary(
        namespace=namespace,
        all_namespaces=all_namespaces,
    )
    if warning:
        warnings.append(warning)

    has_warnings = bool(summary and "No active 'Warning'" not in summary)

    data = {
        "summary": summary,
        "has_warnings": has_warnings,
    }

    return _make_envelope("check_events", data, metadata, warnings)


@mcp.tool()
def scan_network_policies(
    namespace: str | None = None,
    all_namespaces: bool = False,
) -> str:
    """Scan for missing or incomplete NetworkPolicy coverage.

    Checks whether namespaces have NetworkPolicies defined and whether
    a default-deny policy exists. Also checks Pod Security Admission
    labels on namespaces and OpenShift SCC usage on pods.
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    warnings = []

    netpol_summary, netpol_findings, netpol_warning = _scan_network_policies(
        namespace=namespace,
        all_namespaces=all_namespaces,
    )
    if netpol_warning:
        warnings.append(netpol_warning)

    psa_summary, psa_findings, psa_warning = _scan_psa_labels(
        namespace=namespace,
        all_namespaces=all_namespaces,
    )
    if psa_warning:
        warnings.append(psa_warning)

    scc_summary, scc_findings, scc_warning = _scan_scc_usage(
        namespace=namespace,
        all_namespaces=all_namespaces,
    )
    if scc_warning:
        warnings.append(scc_warning)

    all_findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    for extra in [netpol_findings, psa_findings, scc_findings]:
        for sev in all_findings:
            all_findings[sev].extend(extra.get(sev, []))

    ns_info = _namespace_info(namespace, all_namespaces)
    json_result = convert_to_json(all_findings, "", ns_info)

    data = {
        "network_policies": netpol_summary,
        "pod_security_admission": psa_summary,
        "scc_usage": scc_summary,
        "findings": json_result["findings"],
        "counts": json_result["summary"]["by_severity"],
        "total_findings": json_result["summary"]["total"],
    }

    return _make_envelope("scan_network_policies", data, metadata, warnings)


@mcp.tool()
def scan_rbac(
    namespace: str | None = None,
    all_namespaces: bool = False,
) -> str:
    """Scan RBAC for overpermissioned service accounts and dangerous role bindings.

    Checks for cluster-admin bindings, wildcard permissions, pod exec/attach
    access, cluster-wide secret read, escalation verbs (bind/impersonate/escalate),
    and non-default bindings on the default service account.
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    warnings = []

    rbac_summary, rbac_findings, rbac_warning = _scan_rbac(
        namespace=namespace,
        all_namespaces=all_namespaces,
    )
    if rbac_warning:
        warnings.append(rbac_warning)

    ns_info = _namespace_info(namespace, all_namespaces)
    json_result = convert_to_json(rbac_findings, "", ns_info)

    data = {
        "summary": rbac_summary,
        "findings": json_result["findings"],
        "counts": json_result["summary"]["by_severity"],
        "total_findings": json_result["summary"]["total"],
    }

    return _make_envelope("scan_rbac", data, metadata, warnings)


@mcp.tool()
def recon(
    namespace: str | None = None,
    all_namespaces: bool = False,
) -> str:
    """Gather penetration testing reconnaissance data.

    Enumerates exposed services (LoadBalancer/NodePort), ingress routes,
    service accounts, secrets, detected technologies (databases, web servers,
    message queues), network policies, and attack surface analysis.
    """
    metadata = _collect_metadata(namespace, all_namespaces)

    recon_data = _gather_recon_data(
        namespace=namespace,
        all_namespaces=all_namespaces,
    )

    if "technologies" in recon_data and isinstance(recon_data["technologies"], set):
        recon_data["technologies"] = sorted(list(recon_data["technologies"]))

    return _make_envelope("recon", recon_data, metadata, [])


@mcp.tool()
def get_cluster_info(
    namespace: str | None = None,
    all_namespaces: bool = False,
    include_cluster_resources: bool = True,
) -> str:
    """Get a resource inventory and identify permission gaps.

    Lists all accessible OpenShift/Kubernetes resource types with counts, and reports
    which resources were skipped due to insufficient RBAC permissions.
    Useful for understanding the scope and completeness of a security audit.
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    warnings = []

    ns_items, ns_skipped = get_namespaced_resources(
        namespace=namespace,
        all_namespaces=all_namespaces,
    )

    resource_counts = Counter()
    for item in ns_items:
        resource_counts[item.get("kind", "Unknown")] += 1

    cluster_resource_count = 0
    cluster_skipped = {}
    if include_cluster_resources:
        cl_items, cluster_skipped = get_cluster_resources(
            related_namespace=namespace if not all_namespaces else None,
        )
        cluster_resource_count = len(cl_items)
        for item in cl_items:
            resource_counts[item.get("kind", "Unknown")] += 1

    all_skipped = {**ns_skipped, **cluster_skipped}
    if all_skipped:
        warnings.append(f"{len(all_skipped)} resource type(s) inaccessible due to RBAC")

    data = {
        "namespaced_resource_count": len(ns_items),
        "cluster_resource_count": cluster_resource_count,
        "total_resources": len(ns_items) + cluster_resource_count,
        "resource_summary": dict(resource_counts.most_common()),
        "skipped_resources": all_skipped,
    }

    return _make_envelope("get_cluster_info", data, metadata, warnings)


@mcp.tool()
def full_scan(
    namespace: str | None = None,
    all_namespaces: bool = False,
    include_recon: bool = False,
    max_pods: int = 0,
    log_tail: int = 50,
) -> str:
    """Run a comprehensive security scan combining pod security, log scanning,
    event monitoring, and optionally penetration testing reconnaissance.

    This is the recommended starting point for a full security assessment.
    Returns structured findings across all scan types with severity counts
    and policy violation thresholds.
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    ns_info = _namespace_info(namespace, all_namespaces)
    warnings = []

    # Pod security
    pod_summary, pod_findings, pod_warning = _scan_pod_security(
        namespace=namespace,
        all_namespaces=all_namespaces,
        full_output=True,
        max_pods=max_pods,
    )
    if pod_warning:
        warnings.append(pod_warning)

    pod_json = convert_to_json(pod_findings, "", ns_info)

    # Log scanning
    log_summary, checked_patterns, log_warning = _scan_logs(
        namespace=namespace,
        all_namespaces=all_namespaces,
        log_tail=log_tail,
        parallel_workers=10,
        max_pods=max_pods,
    )
    if log_warning:
        warnings.append(log_warning)

    log_exposures = _parse_log_exposures(log_summary)

    # Events
    event_summary, event_warning = _get_event_summary(
        namespace=namespace,
        all_namespaces=all_namespaces,
    )
    if event_warning:
        warnings.append(event_warning)

    # Policy checks
    critical_fail, critical_msg = check_fail_on_policy("CRITICAL", pod_findings, log_summary)
    high_fail, high_msg = check_fail_on_policy("IMPORTANT", pod_findings, log_summary)

    data = {
        "pod_security": {
            "summary": pod_summary,
            "findings": pod_json["findings"],
            "counts": pod_json["summary"]["by_severity"],
            "total_findings": pod_json["summary"]["total"],
        },
        "log_scan": {
            "summary": log_summary,
            "checked_patterns": checked_patterns,
            "exposures": log_exposures,
            "total_exposures": len(log_exposures),
        },
        "events": {
            "summary": event_summary,
            "has_warnings": bool(event_summary and "No active 'Warning'" not in event_summary),
        },
        "policy_check": {
            "would_fail_on_critical": critical_fail,
            "would_fail_on_high": high_fail,
            "critical_summary": critical_msg if critical_fail else None,
            "high_summary": high_msg if high_fail else None,
        },
    }

    # Optional recon
    if include_recon:
        recon_data = _gather_recon_data(
            namespace=namespace,
            all_namespaces=all_namespaces,
        )
        if "technologies" in recon_data and isinstance(recon_data["technologies"], set):
            recon_data["technologies"] = sorted(list(recon_data["technologies"]))
        data["recon"] = recon_data

    return _make_envelope("full_scan", data, metadata, warnings)


@mcp.tool()
def analyze(
    namespace: str | None = None,
    all_namespaces: bool = False,
    operator_name: str | None = None,
    max_pods: int = 0,
    log_tail: int = 50,
) -> str:
    """Run a full security scan and return results with analysis guidance.

    This is the recommended tool for producing a complete security assessment.
    Returns all scan findings plus a structured analysis framework with
    compliance references, so you can produce a report equivalent to the
    Gemini AI analysis. Use this instead of individual scan tools when the
    goal is a comprehensive security report.

    The response includes:
    - All scan findings (pods, logs, network, PSA, SCC, RBAC, events, recon)
    - Compliance reference data (NIST 800-53, FedRAMP, CIS, NSA/CISA controls)
    - Structured analysis framework (report sections, what to cover)
    - Operator access map (if operator_name is provided)
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    warnings = []
    ns_info = _namespace_info(namespace, all_namespaces)

    # Determine namespaces to scan
    if operator_name:
        csv_data = get_csv_data(operator_name, None)
        try:
            operator_info = discover_operator(operator_name)
        except RuntimeError as e:
            return _make_error("analyze", str(e), metadata)
        rbac = map_operator_rbac(operator_info["service_accounts"], operator_info["namespace"])
        operator_info["rbac"] = rbac
        operator_info["crds_owned"] = discover_operator_crds(operator_name, operator_info["namespace"], csv_data)
        operator_info["webhooks"] = discover_operator_webhooks(operator_name, operator_info["namespace"], csv_data)
        operator_info["operand_namespaces"] = discover_operand_namespaces(
            operator_info["crds_owned"], operator_info["namespace"]
        )
        if csv_data:
            operator_info["rbac_drift"] = detect_rbac_drift(csv_data, rbac)
            operator_info["csv_name"] = csv_data.get("metadata", {}).get("name")
            operator_info["operator_version"] = csv_data.get("spec", {}).get("version", "")
            sub = csv_data.get("_subscription", {}).get("spec", {})
            operator_info["supply_chain"] = {
                "image": operator_info.get("image", "unknown"),
                "catalog_source": sub.get("source", ""),
                "channel": sub.get("channel", ""),
                "install_plan_approval": sub.get("installPlanApproval", ""),
            }
        else:
            operator_info["rbac_drift"] = []
            operator_info["operator_version"] = ""
            operator_info["supply_chain"] = {"image": operator_info.get("image", "unknown")}
        operator_info["blast_radius"] = assess_blast_radius(
            rbac, operator_info["crds_owned"], operator_info["webhooks"], operator_info["operand_namespaces"]
        )

        from mango.scanners.operator_exploit import extract_crd_descriptions

        crd_descs = []
        for crd in operator_info["crds_owned"]:
            crd_descs.extend(extract_crd_descriptions(crd["name"]))
        operator_info["operator_profile"] = build_operator_profile(operator_info, csv_data, crd_descs)

        all_ns = set([operator_info["namespace"]])
        all_ns.update(operator_info["operand_namespaces"])
        for rb in rbac.get("role_bindings", []):
            all_ns.add(rb["namespace"])
        operator_info["all_namespaces"] = sorted(all_ns)
        scan_namespaces = operator_info["all_namespaces"]
        ns_info = f"Operator: {operator_name}"
        metadata["scope"] = ns_info
    else:
        operator_info = None
        scan_namespaces = [namespace or "default"]

    # Run all scans across target namespaces
    all_pod_findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    all_log_exposures = []
    event_summary = ""

    for ns in scan_namespaces:
        _, findings, warning = _scan_pod_security(namespace=ns, max_pods=max_pods)
        if warning:
            warnings.append(f"{ns}: {warning}")
        for sev in all_pod_findings:
            all_pod_findings[sev].extend(findings.get(sev, []))

        for scan_fn in [_scan_network_policies, _scan_psa_labels, _scan_scc_usage, _scan_rbac]:
            _, extra_findings, _ = scan_fn(namespace=ns)
            for sev in all_pod_findings:
                all_pod_findings[sev].extend(extra_findings.get(sev, []))

        summary, _, warning = _scan_logs(namespace=ns, log_tail=log_tail)
        if warning:
            warnings.append(f"{ns}: {warning}")
        all_log_exposures.extend(_parse_log_exposures(summary))

    ev_summary, _ = _get_event_summary(
        namespace=namespace if not operator_name else None,
        all_namespaces=all_namespaces or bool(operator_name),
    )

    # Add operator-specific findings
    if operator_info:
        op_findings = generate_operator_findings(operator_info)
        for sev in all_pod_findings:
            all_pod_findings[sev].extend(op_findings.get(sev, []))

    # Build recon data
    combined_recon = {
        "exposed_services": [],
        "ingresses_routes": [],
        "service_accounts": [],
        "secrets": [],
        "technologies": set(),
        "attack_surface": [],
    }
    for ns in scan_namespaces:
        ns_recon = _gather_recon_data(namespace=ns)
        for key in ["exposed_services", "ingresses_routes", "service_accounts", "secrets", "attack_surface"]:
            combined_recon[key].extend(ns_recon.get(key, []))
        combined_recon["technologies"].update(ns_recon.get("technologies", set()))
    combined_recon["technologies"] = sorted(list(combined_recon["technologies"]))

    pod_json = convert_to_json(all_pod_findings, "", ns_info)
    compliance_context = build_compliance_context(all_pod_findings)

    # Build analysis framework — same structure Gemini gets
    from mango.output.report_structure import format_guidelines_for_prompt

    report_guidelines = format_guidelines_for_prompt()

    analysis_framework = f"""
## Analysis Framework

You are a senior-level ethical penetration tester specializing in OpenShift and
Kubernetes security. Produce a professional security audit report — the kind you
would deliver to a client as a pentest deliverable.

This report will be reviewed by security engineers, compliance teams, and
management. It must be specific, actionable, and reference the actual resources
discovered in this scan by name. Think like an attacker: for every vulnerability,
explain HOW it would be exploited step-by-step using the specific pods, service
accounts, and namespaces found.

{report_guidelines}

**Additional Guidelines for AI-Generated Reports:**

- Use ACTUAL resource names from the scan data, never generic placeholders
- Group related findings when they form a combined attack surface
- Note any positive security practices observed
- Include a Reconnaissance Summary mapping exposed services, high-value SAs, and attack surface
- Include Target-Specific testing guidance (not generic OWASP checklists)

### Iterative Investigation

**You SHOULD iterate** to produce the highest quality report. Use the available
tools to verify findings before presenting them as confirmed:

- **verify(findings_json)** — Confirm CRITICAL/HIGH findings using oc auth can-i
  and pod spec checks. Tags findings as CONFIRMED or POTENTIAL. **Always verify
  your top findings before finalizing the report.** CONFIRMED findings carry
  more weight and should be presented with detailed attack scenarios.

- **active_recon(namespace)** — Deploy an ephemeral pod to test real exploitability
  from inside the cluster. Use when you see: missing NetworkPolicies, metadata
  service exposure, cross-namespace risk, or unrestricted egress. Incorporate
  results as CONFIRMED findings with evidence.

- **scan_operator(operator_name)** — Map an operator's full blast radius. Use when
  you find concerning operator SAs or RBAC permissions.

- **scan_rbac(namespace)** — Deep dive into RBAC for specific namespaces.

**Recommended workflow:**
1. Analyze the scan data and draft initial findings
2. **Call verify()** on CRITICAL and HIGH findings to get CONFIRMED/POTENTIAL tags
3. **Call active_recon()** if network exposure or egress risks are present
4. **Call scan_operator()** if operator RBAC concerns exist
5. Incorporate verification and active recon results into the final report
6. Distinguish CONFIRMED vs POTENTIAL findings — this is critical for credibility

The final report should cite verification evidence and active recon results
gathered during the investigation. A report with CONFIRMED findings is
significantly more valuable than one with only POTENTIAL findings.
"""

    data = {
        "scan_results": {
            "findings": pod_json["findings"],
            "counts": pod_json["summary"]["by_severity"],
            "total_findings": pod_json["summary"]["total"],
            "log_exposures": all_log_exposures,
            "events": ev_summary,
            "recon": combined_recon,
        },
        "compliance_context": compliance_context,
        "analysis_framework": analysis_framework,
    }

    if operator_info:
        data["operator"] = {
            "name": operator_info["operator_name"],
            "namespace": operator_info["namespace"],
            "blast_radius": operator_info["blast_radius"],
            "all_namespaces": operator_info["all_namespaces"],
            "dangerous_permissions_count": len(operator_info["rbac"].get("dangerous_permissions", [])),
            "rbac_drift_count": len(operator_info.get("rbac_drift", [])),
            "profile": operator_info.get("operator_profile", {}),
            "access_report": format_operator_report(operator_info, markdown=True),
        }

    attack_paths = build_attack_paths(pod_json["findings"])
    if attack_paths:
        data["attack_paths"] = attack_paths

    from mango.analysis.hypotheses import format_hypotheses_for_agent, generate_hypotheses

    hypotheses = generate_hypotheses(
        pod_json["findings"],
        operator_info=operator_info,
        log_exposures=all_log_exposures,
        attack_paths=attack_paths,
    )
    if hypotheses:
        data["investigation_hypotheses"] = hypotheses
        data["analysis_framework"] += format_hypotheses_for_agent(hypotheses)

    from mango.evidence import get_collector

    collector = get_collector()
    if collector.items:
        data["evidence_trail"] = collector.to_list()
        data["evidence_summary"] = collector.summary()

    return _make_envelope("analyze", data, metadata, warnings)


@mcp.tool()
def scan_operator(
    operator_name: str,
    scan_pods: bool = True,
    scan_logs: bool = True,
    log_tail: int = 50,
    max_pods: int = 0,
) -> str:
    """Discover an operator's full blast radius and scan all its namespaces.

    Given an operator deployment name, discovers the operator's ServiceAccount,
    RBAC access map (ClusterRoles, RoleBindings, dangerous permissions), owned CRDs,
    registered webhooks, operand namespaces, RBAC drift (CSV vs actual), and supply
    chain assessment. Then runs pod security and log scans across ALL discovered
    namespaces. Works on both OpenShift (with OLM/CSV) and vanilla Kubernetes.
    """
    metadata = _collect_metadata(None, False)
    warnings = []

    csv_data = get_csv_data(operator_name, None)
    try:
        operator_info = discover_operator(operator_name)
    except RuntimeError as e:
        return _make_error("scan_operator", str(e), metadata)

    rbac = map_operator_rbac(operator_info["service_accounts"], operator_info["namespace"])
    operator_info["rbac"] = rbac
    operator_info["crds_owned"] = discover_operator_crds(operator_name, operator_info["namespace"], csv_data)
    operator_info["webhooks"] = discover_operator_webhooks(operator_name, operator_info["namespace"], csv_data)
    operator_info["operand_namespaces"] = discover_operand_namespaces(
        operator_info["crds_owned"], operator_info["namespace"]
    )

    if csv_data:
        operator_info["rbac_drift"] = detect_rbac_drift(csv_data, rbac)
        operator_info["csv_name"] = csv_data.get("metadata", {}).get("name")
        operator_info["operator_version"] = csv_data.get("spec", {}).get("version", "")
        sub = csv_data.get("_subscription", {}).get("spec", {})
        operator_info["supply_chain"] = {
            "image": operator_info.get("image", "unknown"),
            "catalog_source": sub.get("source", ""),
            "channel": sub.get("channel", ""),
            "install_plan_approval": sub.get("installPlanApproval", ""),
        }
    else:
        operator_info["rbac_drift"] = []
        operator_info["operator_version"] = ""
        operator_info["supply_chain"] = {"image": operator_info.get("image", "unknown")}

    operator_info["blast_radius"] = assess_blast_radius(
        rbac, operator_info["crds_owned"], operator_info["webhooks"], operator_info["operand_namespaces"]
    )

    from mango.scanners.operator_exploit import extract_crd_descriptions

    crd_descs = []
    for crd in operator_info["crds_owned"]:
        crd_descs.extend(extract_crd_descriptions(crd["name"]))
    operator_info["operator_profile"] = build_operator_profile(operator_info, csv_data, crd_descs)

    all_ns = set([operator_info["namespace"]])
    all_ns.update(operator_info["operand_namespaces"])
    for rb in rbac.get("role_bindings", []):
        all_ns.add(rb["namespace"])
    operator_info["all_namespaces"] = sorted(all_ns)

    metadata["scope"] = f"operator: {operator_name}"
    metadata["operator_namespaces"] = operator_info["all_namespaces"]

    all_pod_findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    all_log_exposures = []

    for ns in operator_info["all_namespaces"]:
        if scan_pods:
            _, findings, warning = _scan_pod_security(namespace=ns, max_pods=max_pods)
            if warning:
                warnings.append(f"{ns}: {warning}")
            for sev in all_pod_findings:
                all_pod_findings[sev].extend(findings.get(sev, []))

        if scan_logs:
            summary, _, warning = _scan_logs(namespace=ns, log_tail=log_tail)
            if warning:
                warnings.append(f"{ns}: {warning}")
            all_log_exposures.extend(_parse_log_exposures(summary))

    operator_findings = generate_operator_findings(operator_info)
    for sev in all_pod_findings:
        all_pod_findings[sev].extend(operator_findings.get(sev, []))

    ns_info = f"Operator: {operator_name}"
    pod_json = convert_to_json(all_pod_findings, "", ns_info)

    data = {
        "operator": {
            "name": operator_info["operator_name"],
            "namespace": operator_info["namespace"],
            "service_accounts": operator_info["service_accounts"],
            "image": operator_info.get("image"),
            "version": operator_info.get("operator_version", ""),
            "blast_radius": operator_info["blast_radius"],
            "all_namespaces": operator_info["all_namespaces"],
            "crds_owned": operator_info["crds_owned"],
            "webhooks": operator_info["webhooks"],
            "dangerous_permissions_count": len(operator_info["rbac"].get("dangerous_permissions", [])),
            "rbac_drift_count": len(operator_info.get("rbac_drift", [])),
            "supply_chain": operator_info.get("supply_chain", {}),
            "profile": operator_info.get("operator_profile", {}),
        },
        "pod_security": {
            "findings": pod_json["findings"],
            "counts": pod_json["summary"]["by_severity"],
            "total_findings": pod_json["summary"]["total"],
        },
        "log_scan": {
            "exposures": all_log_exposures,
            "total_exposures": len(all_log_exposures),
        },
    }

    return _make_envelope("scan_operator", data, metadata, warnings)


@mcp.tool()
def scan_all_operators() -> str:
    """Scan every operator in the cluster and find cross-operator attack chains.

    Discovers all operator deployments, maps each one's RBAC, CRDs, and
    namespace access. Then checks for cross-operator risks:
    - Shared namespaces (privilege confusion)
    - Operator A's SA can create/update Operator B's CRs
    - Operators with cluster-admin affecting all others
    - Cross-operator pod exec access (SA token theft)

    Use this when you want the big picture across all operators, not just one.
    """
    metadata = _collect_metadata(None, True)
    warnings = []

    from mango.scanners.multi_operator import scan_all_operators as _scan_all

    summary, profiles, cross_findings = _scan_all()

    total = sum(len(v) for v in cross_findings.values())
    data = {
        "summary": summary,
        "operator_count": len(profiles),
        "operators": [
            {
                "name": op["name"],
                "namespace": op["namespace"],
                "sa": op["sa"],
                "blast_radius": op["blast_radius"],
                "crd_count": len(op["crds"]),
                "namespace_count": len(op["all_namespaces"]),
            }
            for op in profiles
        ],
        "cross_operator_findings": {sev: findings for sev, findings in cross_findings.items() if findings},
        "total_cross_findings": total,
    }

    if total:
        warnings.append(f"{total} cross-operator risk(s) found")

    return _make_envelope("scan_all_operators", data, metadata, warnings)


@mcp.tool()
def test_operator_escalation(
    operator_name: str,
) -> str:
    """Test operator-specific privilege escalation paths.

    Analyzes the operator's CRD schemas for exploitable fields (image, command,
    privileged, hostPath, serviceAccountName), maps exposed pods to their mounted
    SAs, and traces whether those SAs can create CRs or modify operator config.

    This is the operator-specific attack chain: compromise exposed pod -> use its
    SA to create malicious CR -> operator acts with elevated privileges.

    Use after scan_operator() identifies concerning RBAC or CRD patterns.
    """
    metadata = _collect_metadata(None, False)
    warnings = []

    try:
        operator_info = discover_operator(operator_name)
    except RuntimeError as e:
        return _make_error("test_operator_escalation", str(e), metadata)
    rbac = map_operator_rbac(operator_info["service_accounts"], operator_info["namespace"])
    operator_info["rbac"] = rbac
    csv_data = get_csv_data(operator_name, None)
    operator_info["crds_owned"] = discover_operator_crds(operator_name, operator_info["namespace"], csv_data)
    operator_info["operand_namespaces"] = discover_operand_namespaces(
        operator_info["crds_owned"], operator_info["namespace"]
    )
    all_ns = {operator_info["namespace"]}
    all_ns.update(operator_info["operand_namespaces"])
    for rb in rbac.get("role_bindings", []):
        all_ns.add(rb["namespace"])
    operator_info["all_namespaces"] = sorted(all_ns)
    operator_info["blast_radius"] = assess_blast_radius(
        rbac, operator_info["crds_owned"], {}, operator_info["operand_namespaces"]
    )

    from mango.scanners.operator_exploit import (
        analyze_crd_schema,
        check_operator_config_injection,
        map_exposed_entrypoints,
        run_operator_exploit_analysis,
        trace_sa_permissions,
    )

    findings = run_operator_exploit_analysis(operator_info)
    entrypoints = map_exposed_entrypoints(operator_info["all_namespaces"])

    crd_schemas = {}
    for crd in operator_info.get("crds_owned", []):
        exploitable = analyze_crd_schema(crd["name"])
        if exploitable:
            crd_schemas[crd.get("kind", crd["name"])] = exploitable

    sa_traces = []
    for ep in entrypoints:
        perms = trace_sa_permissions(ep["sa"], ep["sa_namespace"], operator_info)
        if any(p["can_do"] for p in perms):
            sa_traces.append(
                {
                    "pod": f"{ep['namespace']}/{ep['pod']}",
                    "sa": ep["sa"],
                    "exposure": f"{ep['exposure_type']} ({ep['endpoint']})",
                    "permissions": [p for p in perms if p["can_do"]],
                }
            )

    config_injection = check_operator_config_injection(operator_info)

    total = sum(len(v) for v in findings.values())

    data = {
        "operator": operator_name,
        "namespace": operator_info["namespace"],
        "blast_radius": operator_info.get("blast_radius", "UNKNOWN"),
        "operator_sa": operator_info.get("service_accounts", ["unknown"])[0],
        "total_findings": total,
        "findings_by_severity": {sev: len(v) for sev, v in findings.items() if v},
        "exploitable_crd_fields": crd_schemas,
        "exposed_sa_escalation_paths": sa_traces,
        "config_injection_risks": config_injection,
        "entrypoints": [
            {
                "pod": f"{ep['namespace']}/{ep['pod']}",
                "sa": ep["sa"],
                "exposure": f"{ep['exposure_type']} ({ep['endpoint']})",
            }
            for ep in entrypoints
        ],
    }

    return _make_envelope("test_operator_escalation", data, metadata, warnings)


@mcp.tool()
def prove_exploit(
    operator_name: str,
    dry_run: bool = True,
) -> str:
    """Safely demonstrate operator exploitation by creating test CRs.

    Creates minimal test Custom Resources with exploitable fields (privileged,
    hostPath, image, command) and checks whether the operator reconciles them
    into actual privileged resources. Captures evidence of what the operator
    created. Cleans up all test resources afterward.

    IMPORTANT: Set dry_run=False only when you have confirmed with the user
    that live exploitation testing is acceptable. Dry run previews what would
    happen without creating any resources.

    Use after test_operator_escalation() identifies exploitable CRD fields.
    The evidence from this tool should be cited as CONFIRMED findings in
    the final report.
    """
    metadata = _collect_metadata(None, False)
    warnings = []

    try:
        operator_info = discover_operator(operator_name)
    except RuntimeError as e:
        return _make_error("prove_exploit", str(e), metadata)
    rbac = map_operator_rbac(operator_info["service_accounts"], operator_info["namespace"])
    operator_info["rbac"] = rbac
    csv_data = get_csv_data(operator_name, None)
    operator_info["crds_owned"] = discover_operator_crds(operator_name, operator_info["namespace"], csv_data)
    operator_info["operand_namespaces"] = discover_operand_namespaces(
        operator_info["crds_owned"], operator_info["namespace"]
    )
    all_ns = {operator_info["namespace"]}
    all_ns.update(operator_info["operand_namespaces"])
    operator_info["all_namespaces"] = sorted(all_ns)
    operator_info["blast_radius"] = assess_blast_radius(
        rbac, operator_info["crds_owned"], {}, operator_info["operand_namespaces"]
    )

    from mango.scanners.exploit_demo import run_exploit_demonstrations, test_sa_capabilities
    from mango.scanners.operator_exploit import map_exposed_entrypoints

    demo_results = run_exploit_demonstrations(operator_info, dry_run=dry_run)

    sa_evidence = []
    entrypoints = map_exposed_entrypoints(operator_info["all_namespaces"])
    seen_sas = set()
    for ep in entrypoints[:5]:
        sa_key = f"{ep['sa_namespace']}/{ep['sa']}"
        if sa_key in seen_sas:
            continue
        seen_sas.add(sa_key)
        sa_result = test_sa_capabilities(ep["sa"], ep["sa_namespace"])
        if sa_result["evidence"]:
            sa_evidence.append(sa_result)

    confirmed = [r for r in demo_results if r["success"]]

    all_webhook_results = [wr for r in demo_results for wr in r.get("webhook_results", [])]
    webhook_blocked = sum(1 for wr in all_webhook_results if wr.get("blocked"))

    data = {
        "operator": operator_name,
        "dry_run": dry_run,
        "total_tests": len(demo_results),
        "confirmed_exploits": len(confirmed),
        "demonstrations": [
            {
                "field": r["field_tested"],
                "value": str(r["field_value"]),
                "crd": r["crd_kind"],
                "success": r["success"],
                "chain": r["chain"],
                "evidence": r["evidence"],
                "cleanup": r["cleanup_status"],
                "webhook_results": r.get("webhook_results", []),
                "reconciliation_narrative": r.get("behavior", {}).get("reconciliation_narrative", ""),
                "security_context": r.get("security_context", {}),
            }
            for r in demo_results
        ],
        "sa_capability_evidence": sa_evidence,
        "webhook_summary": {
            "total_fields_tested": len(all_webhook_results),
            "blocked": webhook_blocked,
            "not_blocked": len(all_webhook_results) - webhook_blocked,
        },
    }

    if confirmed:
        warnings.append(f"{len(confirmed)} exploit(s) CONFIRMED -- operator creates dangerous resources from CR input")

    return _make_envelope("prove_exploit", data, metadata, warnings)


@mcp.tool()
def test_webhooks(
    operator_name: str,
) -> str:
    """Test whether admission webhooks effectively block dangerous CR fields.

    Creates test CRs with security-sensitive field values (privileged=true,
    hostPath=/, etc.) and checks if admission webhooks reject them.

    Results show which fields are blocked vs accepted:
    - BLOCKED: webhook correctly rejects the dangerous value
    - NOT BLOCKED: webhook exists but does not validate this field

    Use after test_operator_escalation() identifies exploitable CRD fields.
    This determines whether the exploitation path is mitigated by webhooks.
    """
    metadata = _collect_metadata(None, False)
    warnings = []

    try:
        operator_info = discover_operator(operator_name)
    except RuntimeError as e:
        return _make_error("test_webhooks", str(e), metadata)
    csv_data = get_csv_data(operator_name, None)
    crds = discover_operator_crds(operator_name, operator_info["namespace"], csv_data)
    operator_info["crds_owned"] = crds
    operand_ns = discover_operand_namespaces(crds, operator_info["namespace"])
    operator_info["all_namespaces"] = sorted({operator_info["namespace"]} | set(operand_ns))

    from mango.analysis.behavior import test_webhook_effectiveness
    from mango.scanners.operator_exploit import analyze_crd_schema

    all_results = []
    for crd in crds:
        exploitable = analyze_crd_schema(crd["name"])
        if not exploitable:
            continue

        test_fields = []
        seen_rules = set()
        for field in exploitable:
            if field["rule_id"] in seen_rules:
                continue
            seen_rules.add(field["rule_id"])
            field_name = field["field"].split(".")[-1]
            if "privileged" in field_name.lower():
                test_fields.append(("privileged", True))
            elif "image" in field_name.lower():
                test_fields.append(("image", "evil-image:latest"))
            elif "command" in field_name.lower():
                test_fields.append(("command", "cat /etc/shadow"))
            elif "hostpath" in field_name.lower() or "mounthostpath" in field_name.lower():
                test_fields.append(("mountHostPath", "/"))

        if test_fields:
            results = test_webhook_effectiveness(operator_info, crd, test_fields)
            all_results.extend(results)

    blocked = sum(1 for r in all_results if r["blocked"])

    data = {
        "operator": operator_name,
        "total_tests": len(all_results),
        "blocked": blocked,
        "not_blocked": len(all_results) - blocked,
        "results": all_results,
    }

    if all_results and blocked == 0:
        warnings.append("No webhooks blocked any dangerous CR fields -- all exploitation paths are viable")

    return _make_envelope("test_webhooks", data, metadata, warnings)


@mcp.tool()
def active_recon(
    namespace: str | None = None,
    image: str | None = None,
    timeout: int = 120,
    dry_run: bool = False,
    port_scan_scope: str = "top1000",
) -> str:
    """Deploy an ephemeral pod inside the cluster to run active security checks.

    This deploys a short-lived pod into the target namespace and runs probes
    from inside the cluster network: cloud metadata service access, SA token
    permissions, egress testing, kubelet API probing, cross-namespace access,
    TLS validation, plaintext service detection, and port scanning.

    The pod is automatically cleaned up after checks complete.
    Use dry_run=True to see what would happen without deploying.

    port_scan_scope controls undeclared port scanning:
      "top1000" (default) -- nmap top 1000 ports, fast
      "full" -- all 65535 ports, thorough but slow
      "none" -- skip port scanning entirely
    """
    metadata = _collect_metadata(namespace, False)
    warnings = []

    summary, findings, warning = _run_active_recon(
        namespace=namespace or "default",
        image=image,
        timeout=timeout,
        dry_run=dry_run,
        port_scan_scope=port_scan_scope,
    )
    if warning:
        warnings.append(warning)

    ns_info = _namespace_info(namespace, False)
    json_result = convert_to_json(findings, "", ns_info)

    data = {
        "summary": summary,
        "findings": json_result["findings"],
        "counts": json_result["summary"]["by_severity"],
        "total_findings": json_result["summary"]["total"],
        "dry_run": dry_run,
    }

    return _make_envelope("active_recon", data, metadata, warnings)


@mcp.tool()
def verify(
    findings_json: str,
    namespace: str | None = None,
) -> str:
    """Verify security findings using safe runtime probes.

    Takes findings (as JSON array from analyze, full_scan, or scan_pods)
    and attempts to confirm each one using oc auth can-i, pod spec checks,
    and active recon results. Returns findings tagged as CONFIRMED,
    POTENTIAL, or FALSE_POSITIVE with evidence.

    Workflow: call analyze() first, then pass its findings here.
    """
    metadata = _collect_metadata(namespace, False)
    warnings = []

    try:
        findings = json.loads(findings_json)
    except (json.JSONDecodeError, TypeError):
        return _make_envelope("verify", {"error": "Invalid JSON input"}, metadata, ["Could not parse findings JSON"])

    verified = verify_findings(findings, namespace)

    confirmed = sum(1 for f in verified if f.get("verification_status") == "CONFIRMED")
    potential = sum(1 for f in verified if f.get("verification_status") == "POTENTIAL")

    data = {
        "verified_findings": verified,
        "verification_summary": {
            "confirmed": confirmed,
            "potential": potential,
            "total": len(verified),
        },
    }

    return _make_envelope("verify", data, metadata, warnings)


@mcp.tool()
def test_persistence(
    operator_name: str,
    dry_run: bool = True,
) -> str:
    """Test whether compromised operator SAs can establish persistent cluster access.

    Checks four persistence mechanisms: RBAC backdoors (ClusterRoleBinding creation),
    webhook injection (ValidatingWebhook/MutatingWebhook creation), OLM subscription
    tampering, and hostPath persistence (writable host mounts).

    All checks use auth-can-i (safe, read-only) by default. Use after prove_exploit()
    to answer "can the attacker STAY?" after initial exploitation.
    """
    metadata = _collect_metadata(None, False)
    warnings = []

    try:
        operator_info = discover_operator(operator_name)
    except RuntimeError as e:
        return _make_error("test_persistence", str(e), metadata)
    rbac = map_operator_rbac(operator_info["service_accounts"], operator_info["namespace"])
    operator_info["rbac"] = rbac
    csv_data = get_csv_data(operator_name, None)
    operator_info["crds_owned"] = discover_operator_crds(operator_name, operator_info["namespace"], csv_data)
    operator_info["all_namespaces"] = [operator_info["namespace"]]
    operand_ns = discover_operand_namespaces(operator_info["crds_owned"], operator_info["namespace"])
    operator_info["all_namespaces"].extend(operand_ns)

    from mango.scanners.persistence import test_persistence_mechanisms

    results = test_persistence_mechanisms(operator_info, dry_run=dry_run)

    s = results["summary"]
    if s["persistence_possible"]:
        warnings.append(
            f"{s['persistence_possible']} persistence mechanism(s) available — attacker can maintain access"
        )

    metadata["scope"] = f"operator: {operator_name}"
    return _make_envelope("test_persistence", results, metadata, warnings)


@mcp.tool()
def scan_tenant_isolation(
    namespace: str | None = None,
    tenant_namespaces: str | None = None,
    all_namespaces: bool = False,
) -> str:
    """Test multi-tenancy isolation between namespaces.

    Runs 6 passive checks: SA isolation matrix (cross-namespace RBAC access),
    webhook tenant scope, resource quotas/LimitRange, node scheduling isolation,
    data-plane network isolation, and cross-namespace references.

    Use tenant_namespaces (comma-separated) to specify which namespaces to test,
    or set all_namespaces=True to auto-discover. The target namespace is tested
    against all other tenant namespaces.
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    warnings = []

    from mango.scanners.tenant import scan_tenant_isolation as _scan_tenant_isolation

    summary, findings, warning = _scan_tenant_isolation(
        namespace=namespace or "default",
        tenant_namespaces=tenant_namespaces,
        all_namespaces=all_namespaces,
    )
    if warning:
        warnings.append(warning)

    ns_info = _namespace_info(namespace, all_namespaces)
    json_result = convert_to_json(findings, "", ns_info)

    data = {
        "summary": summary,
        "findings": json_result["findings"],
        "counts": json_result["summary"]["by_severity"],
        "total_findings": json_result["summary"]["total"],
    }

    return _make_envelope("scan_tenant_isolation", data, metadata, warnings)


@mcp.tool()
def scan_tenant_test(
    target_namespace: str,
    tenant_namespace: str | None = None,
    image: str | None = None,
    timeout: int = 120,
    dry_run: bool = False,
) -> str:
    """Deploy a simulated attacker tenant pod to prove namespace isolation.

    Deploys a recon pod in a separate namespace (the attacker) and tests what
    it can access in the target namespace: API resources (secrets, pods,
    configmaps), network reach to services, DNS discovery, cloud metadata,
    and egress.

    Use tenant_namespace to specify an existing namespace as the attacker.
    If not specified, a temporary namespace is created and cleaned up after.
    Use dry_run=True to see what would happen without deploying.
    """
    metadata = _collect_metadata(target_namespace, False)
    warnings = []

    from mango.scanners.tenant import run_simulated_attacker_tenant

    summary, findings, warning = run_simulated_attacker_tenant(
        target_ns=target_namespace,
        tenant_ns=tenant_namespace,
        image=image,
        timeout=timeout,
        dry_run=dry_run,
    )
    if warning:
        warnings.append(warning)

    ns_info = _namespace_info(target_namespace, False)
    json_result = convert_to_json(findings, "", ns_info)

    data = {
        "summary": summary,
        "findings": json_result["findings"],
        "counts": json_result["summary"]["by_severity"],
        "total_findings": json_result["summary"]["total"],
        "dry_run": dry_run,
    }

    return _make_envelope("scan_tenant_test", data, metadata, warnings)


@mcp.tool()
def scan_external_surface(
    namespace: str | None = None,
    all_namespaces: bool = False,
    cluster_wide: bool = False,
) -> str:
    """Gather external attack surface intelligence from inside the cluster.

    Discovers Routes, Ingresses, NodePort/LoadBalancer services with external IPs,
    and cluster-wide endpoints (API server, console, OAuth, image registry).
    Identifies technology-specific unauthenticated endpoints (Prometheus, Grafana,
    Alertmanager, Kibana, ArgoCD, Jenkins).

    Returns tool-ready output: hostname list (Nuclei/ffuf), nmap command, URL
    list (Burp). Set cluster_wide=True for full external surface including
    cluster endpoints.
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    warnings = []

    from mango.scanners.external_surface import (
        format_external_surface,
        format_for_tools,
    )
    from mango.scanners.external_surface import (
        scan_external_surface as _scan_external,
    )

    surface = _scan_external(
        namespace=namespace,
        all_namespaces=all_namespaces,
        cluster_wide=cluster_wide,
    )

    data = {
        "surface": format_external_surface(surface),
        "tool_ready": format_for_tools(surface),
        "routes": len(surface.get("routes", [])),
        "ingresses": len(surface.get("ingresses", [])),
        "nodeports": len(surface.get("nodeport_lb", [])),
        "cluster_endpoints": len(surface.get("cluster_endpoints", [])),
        "tech_endpoints": len(surface.get("tech_endpoints", [])),
    }

    return _make_envelope("scan_external_surface", data, metadata, warnings)


if __name__ == "__main__":
    mcp.run(transport="stdio")
