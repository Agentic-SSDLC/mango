"""Scan metadata collection and formatting."""

import json
import sys
from datetime import datetime

from kubectl_recon.client import get_text
from kubectl_recon.constants import VERSION


def collect_scan_metadata(args, scan_start):
    """Collect cluster and scan metadata for audit evidence."""
    metadata = {
        "scanner": "kubectl-recon",
        "scanner_version": VERSION,
        "scan_start": scan_start,
        "scan_end": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "args": " ".join(sys.argv[1:]),
    }

    try:
        version_output = get_text(["version", "-o", "json"])
        if version_output:
            version_info = json.loads(version_output)
            sv = version_info.get("serverVersion", {})
            metadata["k8s_version"] = f"{sv.get('major', '?')}.{sv.get('minor', '?')}"
        else:
            metadata["k8s_version"] = "unknown"
    except Exception:
        metadata["k8s_version"] = "unknown"

    metadata["platform"] = "Kubernetes"
    metadata["platform_version"] = metadata["k8s_version"]
    metadata["managed_platform_note"] = ""
    try:
        from kubectl_recon.client import get_single_json

        cv = get_single_json("clusterversion", "version")
        ocp_version = cv.get("status", {}).get("desired", {}).get("version", "")
        if ocp_version:
            metadata["platform"] = "OpenShift"
            metadata["platform_version"] = ocp_version

            infra = get_single_json("infrastructure", "cluster")
            infra_status = infra.get("status", {})
            platform_type = infra_status.get("platformStatus", {}).get("type", "")
            control_plane = infra_status.get("controlPlaneTopology", "")
            etcd_domain = infra_status.get("etcdDiscoveryDomain", "")

            is_rosa = platform_type == "AWS" and ("rosa" in etcd_domain.lower() or control_plane == "External")
            is_aro = platform_type == "Azure" and control_plane == "External"

            if is_rosa:
                metadata["platform"] = "OpenShift (ROSA)"
                metadata["managed_platform_note"] = "Managed control plane (AWS) — API server and etcd are not in scope"
            elif is_aro:
                metadata["platform"] = "OpenShift (ARO)"
                metadata["managed_platform_note"] = (
                    "Managed control plane (Azure) — API server and etcd are not in scope"
                )
            elif platform_type == "AWS":
                metadata["platform"] = "OpenShift on AWS"
            elif platform_type == "Azure":
                metadata["platform"] = "OpenShift on Azure"
            elif platform_type == "GCP":
                metadata["platform"] = "OpenShift on GCP"
            elif platform_type:
                metadata["platform"] = f"OpenShift on {platform_type}"
    except Exception:
        pass

    try:
        nodes_output = get_text(["get", "nodes", "--no-headers"])
        if nodes_output:
            metadata["node_count"] = len([line for line in nodes_output.splitlines() if line.strip()])
        else:
            metadata["node_count"] = "unknown"
    except Exception:
        metadata["node_count"] = "unknown"

    if args.all_namespaces:
        metadata["scope"] = "cluster-wide"
    else:
        metadata["scope"] = f"namespace: {args.namespace}"

    return metadata


def add_scan_stats(metadata, pod_security_findings=None, namespaces_scanned=None):
    """Add scan statistics to metadata after scanning completes."""
    if pod_security_findings:
        total = sum(len(v) for v in pod_security_findings.values())
        metadata["total_findings"] = total
        metadata["findings_by_severity"] = {
            sev: len(findings) for sev, findings in pod_security_findings.items() if findings
        }
    if namespaces_scanned:
        metadata["namespaces_scanned"] = (
            len(namespaces_scanned) if isinstance(namespaces_scanned, list) else namespaces_scanned
        )


def format_metadata_header(metadata):
    """Format scan metadata as a markdown header block."""
    lines = [
        "## Scan Metadata\n",
        "| Field | Value |",
        "|-------|-------|",
        f"| Scanner | {metadata['scanner']} v{metadata['scanner_version']} |",
        f"| Scan Start | {metadata['scan_start']} |",
        f"| Scan End | {metadata['scan_end']} |",
        f"| Platform | {metadata.get('platform', 'Kubernetes')} {metadata.get('platform_version', metadata.get('cluster_version', 'unknown'))} |",
        f"| Kubernetes Version | {metadata.get('k8s_version', metadata.get('cluster_version', 'unknown'))} |",
        f"| Nodes | {metadata['node_count']} |",
        f"| Scope | {metadata['scope']} |",
    ]
    if metadata.get("namespaces_scanned"):
        lines.append(f"| Namespaces Scanned | {metadata['namespaces_scanned']} |")
    if metadata.get("total_findings") is not None:
        lines.append(f"| Total Findings | {metadata['total_findings']} |")
    lines.append(f"| Arguments | `{metadata['args']}` |")
    lines.append("")
    return "\n".join(lines)
