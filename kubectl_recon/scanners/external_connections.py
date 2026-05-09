"""External connection mapping -- discover what external services operators connect to."""

import re
import sys

from kubectl_recon.client import get_json

EXTERNAL_URL_PATTERN = re.compile(
    r"(?:https?|postgres(?:ql)?|mysql|mongodb|redis|amqp|grpc|ldaps?|s3|kafka)://"
    r"(?:[^@\s]+@)?"
    r"([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::(\d+))?(?:/\S*)?"
)

CLOUD_ENDPOINT_PATTERNS = {
    "AWS RDS": re.compile(r"[a-z0-9-]+\.rds\.amazonaws\.com"),
    "AWS S3": re.compile(r"s3[.-](?:us|eu|ap|sa|ca|me|af)-\S*\.amazonaws\.com|[a-z0-9-]+\.s3\.amazonaws\.com"),
    "AWS SQS": re.compile(r"sqs\.\S+\.amazonaws\.com"),
    "AWS DynamoDB": re.compile(r"dynamodb\.\S+\.amazonaws\.com"),
    "Azure SQL": re.compile(r"[a-z0-9-]+\.database\.windows\.net"),
    "Azure Storage": re.compile(r"[a-z0-9-]+\.blob\.core\.windows\.net"),
    "GCP Cloud SQL": re.compile(r"[a-z0-9-]+\.cloudsql\.goog"),
    "GCP Storage": re.compile(r"storage\.googleapis\.com"),
    "ElasticCloud": re.compile(r"[a-z0-9-]+\.es\.\S+\.aws\.found\.io"),
}


def scan_external_connections(namespace=None, all_namespaces=False, operator_info=None):
    """Map external services that pods and operators connect to.

    Scans env vars, ConfigMap values, and container args for external URLs.
    Reports what databases, APIs, and cloud services each workload connects to.

    Returns (summary, findings_dict, warning)
    """
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    connections = []

    namespaces_to_scan = []
    if operator_info:
        namespaces_to_scan = operator_info.get("all_namespaces", [operator_info.get("namespace", "")])
    elif all_namespaces:
        ns_list = get_json("namespaces")
        namespaces_to_scan = [ns.get("metadata", {}).get("name", "") for ns in ns_list]
    elif namespace:
        namespaces_to_scan = [namespace]
    else:
        namespaces_to_scan = ["default"]

    print("  Mapping external connections...", file=sys.stderr)

    for ns in namespaces_to_scan:
        pods = get_json("pods", namespace=ns)
        configmaps = get_json("configmaps", namespace=ns)

        for pod in pods:
            pod_name = pod.get("metadata", {}).get("name", "")
            pod_id = f"{ns}/{pod_name}"
            spec = pod.get("spec", {})

            for container in spec.get("containers", []) + spec.get("initContainers", []):
                for env in container.get("env", []):
                    _extract_connections(env.get("value", ""), pod_id, f"env:{env.get('name', '?')}", connections)
                for arg in (container.get("command") or []) + (container.get("args") or []):
                    _extract_connections(str(arg), pod_id, "command/args", connections)

        for cm in configmaps:
            cm_name = cm.get("metadata", {}).get("name", "")
            cm_id = f"{ns}/ConfigMap:{cm_name}"
            for key, value in cm.get("data", {}).items():
                _extract_connections(value, cm_id, f"key:{key}", connections)

    seen = set()
    for conn in connections:
        dedup_key = f"{conn['resource']}:{conn['endpoint']}"
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        cloud_service = conn.get("cloud_service")
        if cloud_service:
            findings["INFO"].append(
                f"ℹ️  {conn['resource']}: Connects to {cloud_service} at {conn['endpoint']} "
                f"(in {conn['source']}) -- Compromise gives access to this cloud resource"
            )
        else:
            findings["INFO"].append(
                f"ℹ️  {conn['resource']}: Connects to external endpoint {conn['endpoint']} (in {conn['source']})"
            )

    total = len(connections)
    summary = "--- EXTERNAL CONNECTION MAP ---\n"
    summary += f"Scanned {len(namespaces_to_scan)} namespace(s)\n"
    if total:
        cloud_count = sum(1 for c in connections if c.get("cloud_service"))
        summary += f"Found {total} external connection(s)"
        if cloud_count:
            summary += f" ({cloud_count} cloud services)"
        summary += "\n"
    else:
        summary += "No external connections found\n"
    return summary, findings, None


def _extract_connections(value, resource_id, source_label, connections):
    """Extract external URLs from a string value."""
    if not isinstance(value, str):
        return

    if ".svc.cluster.local" in value:
        return

    for match in EXTERNAL_URL_PATTERN.finditer(value):
        hostname = match.group(1)
        port = match.group(2)

        if "." not in hostname:
            continue
        if hostname in ("localhost", "127.0.0.1", "0.0.0.0"):
            continue

        endpoint = f"{hostname}:{port}" if port else hostname
        cloud_service = None
        for service_name, pattern in CLOUD_ENDPOINT_PATTERNS.items():
            if pattern.search(hostname):
                cloud_service = service_name
                break

        connections.append(
            {
                "resource": resource_id,
                "source": source_label,
                "endpoint": endpoint,
                "hostname": hostname,
                "port": port,
                "cloud_service": cloud_service,
            }
        )
