"""DNS name squatting detection -- find short service references vulnerable to interception.

Kubernetes pods have DNS search domains:
  <namespace>.svc.cluster.local, svc.cluster.local, cluster.local

This means:
  - 'redis:6379' resolves as redis.<namespace>.svc.cluster.local
  - 'db.staging' resolves as db.staging.svc.cluster.local (service 'db' in namespace 'staging')
  - 'api.internal' resolves as api.internal.svc.cluster.local

An attacker who can create a Service with the right name in the right namespace
intercepts traffic intended for a different service or external endpoint.
"""

import re
import sys

from kubectl_recon.client import get_json

FQDN_PATTERN = re.compile(r"\.svc\.cluster\.local")
SERVICE_REF_PATTERN = re.compile(r"(?:https?://|)([a-z][a-z0-9-]{0,62})(?::(\d+))")
URL_PATTERN = re.compile(r"(?:https?|redis|mongodb|postgres(?:ql)?|mysql|amqp|grpc)://([a-z][a-z0-9.-]*?)(?::(\d+)|/)")

IGNORED_HOSTS = {"localhost", "0", "127", "0.0.0.0"}


def _extract_service_refs(value):
    """Extract potential service references vulnerable to DNS search domain interception.

    Returns list of dicts: {hostname, port, type} where type is:
      'short' -- single-label name (redis:6379) -> resolves in pod's namespace
      'dotted' -- two-label name (db.staging) -> resolves as service 'db' in namespace 'staging'
    """
    if not isinstance(value, str):
        return []

    if FQDN_PATTERN.search(value):
        return []

    refs = []
    seen = set()

    for match in URL_PATTERN.finditer(value):
        hostname = match.group(1)
        port = match.group(2)
        _classify_hostname(hostname, port, refs, seen)

    if not URL_PATTERN.search(value):
        for match in SERVICE_REF_PATTERN.finditer(value):
            hostname = match.group(1)
            port = match.group(2)
            if hostname not in ("http", "https"):
                _classify_hostname(hostname, port, refs, seen)

    return refs


def _classify_hostname(hostname, port, refs, seen):
    """Classify a hostname as short, dotted (interceptable), or safe (external)."""
    if hostname in IGNORED_HOSTS:
        return

    key = (hostname, port)
    if key in seen:
        return
    seen.add(key)

    parts = hostname.split(".")

    if len(parts) == 1:
        refs.append({"hostname": hostname, "port": port, "type": "short"})
    elif len(parts) == 2:
        name, target_ns = parts
        refs.append(
            {
                "hostname": hostname,
                "port": port,
                "type": "dotted",
                "service_name": name,
                "target_namespace": target_ns,
            }
        )
    elif len(parts) == 3 and parts[1] == "svc":
        return
    # 3+ dots with real TLD structure = external, ignore


def scan_dns_interception(namespace=None, all_namespaces=False, operator_info=None):
    """Scan for short DNS service references vulnerable to name squatting.

    When a pod references a service by short name (e.g., 'redis:6379' instead of
    'redis.namespace.svc.cluster.local:6379'), an attacker who can create a Service
    with that name in the calling pod's namespace intercepts the traffic.

    Returns (summary, findings, warning)
    """
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    vulnerable_refs = []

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

    print("  Scanning for DNS interception risks (short names + search domain abuse)...", file=sys.stderr)

    # Fetch all namespace names to check if dotted references resolve to existing namespaces
    all_namespace_names = set(namespaces_to_scan)
    ns_list = get_json("namespaces")
    all_namespace_names.update(ns.get("metadata", {}).get("name", "") for ns in ns_list)

    for ns in namespaces_to_scan:
        pods = get_json("pods", namespace=ns)
        configmaps = get_json("configmaps", namespace=ns)
        services = get_json("services", namespace=ns)

        existing_svc_names = {s.get("metadata", {}).get("name", "") for s in services}

        def _collect_refs(resource_id, source_label, value, _ns=ns, _svc_names=existing_svc_names):
            for ref in _extract_service_refs(value):
                ref["resource"] = resource_id
                ref["source"] = source_label
                ref["caller_namespace"] = _ns
                ref["caller_svc_names"] = _svc_names
                vulnerable_refs.append(ref)

        for pod in pods:
            pod_name = pod.get("metadata", {}).get("name", "")
            pod_id = f"{ns}/{pod_name}"
            spec = pod.get("spec", {})

            for container in spec.get("containers", []) + spec.get("initContainers", []):
                for env in container.get("env", []):
                    _collect_refs(pod_id, f"env var '{env.get('name', '?')}'", env.get("value", ""))
                for arg in (container.get("command") or []) + (container.get("args") or []):
                    _collect_refs(pod_id, "container command/args", str(arg))

        for cm in configmaps:
            cm_name = cm.get("metadata", {}).get("name", "")
            cm_id = f"{ns}/ConfigMap:{cm_name}"
            for key, value in cm.get("data", {}).items():
                _collect_refs(cm_id, f"ConfigMap key '{key}'", value)

    seen = set()
    for ref in vulnerable_refs:
        hostname = ref["hostname"]
        port = ref.get("port", "")
        display = f"{hostname}:{port}" if port else hostname
        dedup_key = f"{ref['resource']}:{display}"
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        if ref["type"] == "short":
            if hostname not in ref["caller_svc_names"]:
                findings["IMPORTANT"].append(
                    f"⚠️  {ref['resource']}: References '{display}' by short name "
                    f"(in {ref['source']}) -- No service named '{hostname}' exists in namespace "
                    f"'{ref['caller_namespace']}'. An attacker can create one to intercept traffic "
                    f"(DNS name squatting)"
                )
            else:
                findings["MODERATE"].append(
                    f"⚠️  {ref['resource']}: References '{display}' by short name "
                    f"(in {ref['source']}) instead of FQDN -- Vulnerable to interception if "
                    f"the existing service is replaced by an attacker"
                )

        elif ref["type"] == "dotted":
            target_ns = ref.get("target_namespace", "")
            svc_name = ref.get("service_name", "")
            if target_ns in all_namespace_names:
                findings["IMPORTANT"].append(
                    f"⚠️  {ref['resource']}: References '{display}' (in {ref['source']}) -- "
                    f"DNS search domains resolve this as service '{svc_name}' in namespace '{target_ns}' "
                    f"(which exists). An attacker who creates Service '{svc_name}' in namespace '{target_ns}' "
                    f"intercepts traffic intended for external '{hostname}'"
                )
            else:
                findings["LOW"].append(
                    f"ℹ️  {ref['resource']}: References '{display}' (in {ref['source']}) by dotted name -- "
                    f"Would resolve via search domain as service '{svc_name}' in namespace '{target_ns}' "
                    f"if that namespace is created"
                )

    total = sum(len(v) for v in findings.values())
    summary = "--- DNS INTERCEPTION SCAN ---\n"
    summary += f"Scanned {len(namespaces_to_scan)} namespace(s), found {len(vulnerable_refs)} short DNS reference(s)\n"
    if total:
        summary += f"Found {total} DNS interception risk(s)\n"
    else:
        summary += "No DNS interception risks found\n"
    return summary, findings, None
