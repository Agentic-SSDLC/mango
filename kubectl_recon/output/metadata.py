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
            metadata["cluster_version"] = f"{sv.get('major', '?')}.{sv.get('minor', '?')}"
        else:
            metadata["cluster_version"] = "unknown"
    except Exception:
        metadata["cluster_version"] = "unknown"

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


def format_metadata_header(metadata):
    """Format scan metadata as a markdown header block."""
    lines = [
        "## Scan Metadata\n",
        "| Field | Value |",
        "|-------|-------|",
        f"| Scanner | {metadata['scanner']} v{metadata['scanner_version']} |",
        f"| Scan Start | {metadata['scan_start']} |",
        f"| Scan End | {metadata['scan_end']} |",
        f"| Cluster Version | {metadata['cluster_version']} |",
        f"| Nodes | {metadata['node_count']} |",
        f"| Scope | {metadata['scope']} |",
        f"| Arguments | `{metadata['args']}` |",
        "",
    ]
    return "\n".join(lines)
