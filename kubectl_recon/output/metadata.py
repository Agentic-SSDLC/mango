"""Scan metadata collection and formatting."""

import json
import time
import subprocess
import sys
from datetime import datetime
from kubectl_recon.constants import VERSION, OC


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
        out = subprocess.check_output(
            [OC, "version", "-o", "json"], stderr=subprocess.DEVNULL
        )
        version_info = json.loads(out)
        sv = version_info.get("serverVersion", {})
        metadata["cluster_version"] = f"{sv.get('major', '?')}.{sv.get('minor', '?')}"
    except Exception:
        metadata["cluster_version"] = "unknown"

    try:
        out = subprocess.check_output(
            [OC, "get", "nodes", "--no-headers"], stderr=subprocess.DEVNULL
        )
        metadata["node_count"] = len([l for l in out.decode().strip().splitlines() if l.strip()])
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
        f"| Field | Value |",
        f"|-------|-------|",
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


