"""MCP server for kubectl-recon — exposes Kubernetes security scanning as Claude tools."""

import importlib.util
import json
import os
import re
import subprocess
from collections import Counter
from datetime import datetime

from mcp.server.fastmcp import FastMCP

# Dynamically import kubectl-recon.py (hyphenated filename can't use normal import)
_here = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "kubectl_recon",
    os.path.join(_here, "kubectl-recon.py"),
)
kr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(kr)

mcp = FastMCP(
    name="kubectl-recon",
    instructions=(
        "Kubernetes and OpenShift security scanner. Scans pod configurations "
        "for 40+ security misconfigurations, checks logs for leaked secrets and "
        "credentials, monitors warning events, and gathers penetration testing "
        "reconnaissance data. Requires kubectl to be configured with cluster access. "
        "All scanning is offline — no external AI calls are made."
    ),
)


# --- Helpers ---


def _namespace_info(namespace: str | None, all_namespaces: bool) -> str:
    if all_namespaces:
        return "All namespaces (cluster-wide)"
    return f"Namespace: {namespace or 'default'}"


def _collect_metadata(namespace: str | None, all_namespaces: bool) -> dict:
    meta = {
        "scanner": "kubectl-recon",
        "scanner_version": kr.VERSION,
        "scan_start": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scope": _namespace_info(namespace, all_namespaces),
    }
    try:
        out = subprocess.check_output(
            ["kubectl", "version", "-o", "json"], stderr=subprocess.DEVNULL
        )
        sv = json.loads(out).get("serverVersion", {})
        meta["cluster_version"] = f"{sv.get('major', '?')}.{sv.get('minor', '?')}"
    except Exception:
        meta["cluster_version"] = "unknown"
    try:
        out = subprocess.check_output(
            ["kubectl", "get", "nodes", "--no-headers"], stderr=subprocess.DEVNULL
        )
        meta["node_count"] = len([l for l in out.decode().strip().splitlines() if l.strip()])
    except Exception:
        meta["node_count"] = "unknown"
    return meta


def _finalize_metadata(meta: dict) -> dict:
    meta["scan_end"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
    return meta


def _make_envelope(tool_name: str, data: dict, metadata: dict, warnings: list) -> str:
    return json.dumps({
        "tool": tool_name,
        "metadata": _finalize_metadata(metadata),
        "data": data,
        "warnings": [w for w in warnings if w],
    }, indent=2, default=str)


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
            exposures.append({
                "namespace": namespace,
                "pod": pod,
                "matched_patterns": patterns,
            })
    return exposures


# --- Tools ---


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

    summary, findings, warning = kr.scan_pod_security(
        namespace=namespace,
        all_namespaces=all_namespaces,
        full_output=True,
        max_pods=max_pods,
    )
    if warning:
        warnings.append(warning)

    json_result = kr.convert_to_json(findings, "", ns_info)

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

    summary, checked_patterns, warning = kr.scan_logs(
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
    """Check for Kubernetes warning events (CrashLoopBackOff, OOMKilled, etc.).

    Fetches active warning-type events and summarizes them by reason and
    involved object. Useful for identifying failing workloads and instability.
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    warnings = []

    summary, warning = kr.get_event_summary(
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

    recon_data = kr.gather_recon_data(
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

    Lists all accessible Kubernetes resource types with counts, and reports
    which resources were skipped due to insufficient RBAC permissions.
    Useful for understanding the scope and completeness of a security audit.
    """
    metadata = _collect_metadata(namespace, all_namespaces)
    warnings = []

    ns_items, ns_skipped = kr.get_namespaced_resources(
        namespace=namespace,
        all_namespaces=all_namespaces,
    )

    resource_counts = Counter()
    for item in ns_items:
        resource_counts[item.get("kind", "Unknown")] += 1

    cluster_resource_count = 0
    cluster_skipped = {}
    if include_cluster_resources:
        cl_items, cluster_skipped = kr.get_cluster_resources(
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
    pod_summary, pod_findings, pod_warning = kr.scan_pod_security(
        namespace=namespace,
        all_namespaces=all_namespaces,
        full_output=True,
        max_pods=max_pods,
    )
    if pod_warning:
        warnings.append(pod_warning)

    pod_json = kr.convert_to_json(pod_findings, "", ns_info)

    # Log scanning
    log_summary, checked_patterns, log_warning = kr.scan_logs(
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
    event_summary, event_warning = kr.get_event_summary(
        namespace=namespace,
        all_namespaces=all_namespaces,
    )
    if event_warning:
        warnings.append(event_warning)

    # Policy checks
    critical_fail, critical_msg = kr.check_fail_on_policy("CRITICAL", pod_findings, log_summary)
    high_fail, high_msg = kr.check_fail_on_policy("HIGH", pod_findings, log_summary)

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
        recon_data = kr.gather_recon_data(
            namespace=namespace,
            all_namespaces=all_namespaces,
        )
        if "technologies" in recon_data and isinstance(recon_data["technologies"], set):
            recon_data["technologies"] = sorted(list(recon_data["technologies"]))
        data["recon"] = recon_data

    return _make_envelope("full_scan", data, metadata, warnings)


if __name__ == "__main__":
    mcp.run(transport="stdio")
