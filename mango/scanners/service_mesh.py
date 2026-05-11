"""Service mesh security scanning — Istio / OpenShift Service Mesh."""

from mango.client import get_json


def scan_service_mesh(namespace=None, all_namespaces=False):
    """Check service mesh mTLS enforcement, authorization policies, and sidecar injection."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    has_mesh = False

    has_mesh |= _check_mtls_enforcement(findings, namespace, all_namespaces)
    has_mesh |= _check_authorization_policies(findings, namespace, all_namespaces)
    has_mesh |= _check_sidecar_injection(findings, namespace, all_namespaces)

    if not has_mesh:
        return "", findings, None

    total = sum(len(v) for v in findings.values())
    summary = "--- SERVICE MESH SCAN ---\n"
    summary += f"Found {total} service mesh issue(s)\n" if total else "Service mesh configuration OK\n"
    return summary, findings, None


def _check_mtls_enforcement(findings, namespace, all_namespaces):
    peers = get_json("peerauthentications.security.istio.io", namespace=namespace, all_namespaces=all_namespaces)
    if not peers:
        return False

    has_strict_mesh_wide = False

    for pa in peers:
        pa_name = pa.get("metadata", {}).get("name", "unknown")
        pa_ns = pa.get("metadata", {}).get("namespace", "unknown")
        mode = pa.get("spec", {}).get("mtls", {}).get("mode", "PERMISSIVE")
        selector = pa.get("spec", {}).get("selector", {})

        if pa_name == "default" and pa_ns == "istio-system" and mode == "STRICT":
            has_strict_mesh_wide = True

        if mode == "DISABLE":
            findings["IMPORTANT"].append(
                f"⚠️  {pa_ns}/{pa_name}: PeerAuthentication mTLS DISABLED "
                f"— plaintext traffic accepted, no mutual authentication [K8S-SEC-096]"
            )
        elif mode == "PERMISSIVE":
            if selector:
                findings["MODERATE"].append(
                    f"⚠️  {pa_ns}/{pa_name}: PeerAuthentication mTLS PERMISSIVE "
                    f"— accepts both plaintext and mTLS connections [K8S-SEC-096]"
                )
            else:
                findings["IMPORTANT"].append(
                    f"⚠️  {pa_ns}/{pa_name}: Namespace-wide PeerAuthentication mTLS PERMISSIVE "
                    f"— all pods accept plaintext, mTLS not enforced [K8S-SEC-096]"
                )

    if peers and not has_strict_mesh_wide:
        mesh_wide = [p for p in peers if p.get("metadata", {}).get("name") == "default"
                     and p.get("metadata", {}).get("namespace") == "istio-system"]
        if not mesh_wide:
            findings["IMPORTANT"].append(
                "⚠️  Cluster: No mesh-wide PeerAuthentication with STRICT mTLS "
                "— individual namespaces may fall back to PERMISSIVE [K8S-SEC-096]"
            )

    return True


def _check_authorization_policies(findings, namespace, all_namespaces):
    policies = get_json("authorizationpolicies.security.istio.io", namespace=namespace, all_namespaces=all_namespaces)
    if not policies:
        return False

    for pol in policies:
        pol_name = pol.get("metadata", {}).get("name", "unknown")
        pol_ns = pol.get("metadata", {}).get("namespace", "unknown")
        spec = pol.get("spec", {})
        action = spec.get("action", "ALLOW")
        rules = spec.get("rules", [])

        if action == "ALLOW" and not rules:
            findings["IMPORTANT"].append(
                f"⚠️  {pol_ns}/{pol_name}: AuthorizationPolicy ALLOW with no rules "
                f"— allows all traffic to matched workloads [K8S-SEC-097]"
            )
            continue

        for rule in rules:
            froms = rule.get("from", [])
            if not froms and action == "ALLOW":
                findings["MODERATE"].append(
                    f"⚠️  {pol_ns}/{pol_name}: AuthorizationPolicy rule with empty 'from' "
                    f"— allows traffic from any source [K8S-SEC-097]"
                )

    return True


def _check_sidecar_injection(findings, namespace, all_namespaces):
    pods = get_json("pods", namespace=namespace, all_namespaces=all_namespaces)
    if not pods:
        return False

    mesh_ns = set()
    for ns_obj in get_json("namespaces"):
        labels = ns_obj.get("metadata", {}).get("labels", {})
        if labels.get("istio-injection") == "enabled" or "istio.io/rev" in labels:
            mesh_ns.add(ns_obj.get("metadata", {}).get("name", ""))

    if not mesh_ns:
        return False

    for pod in pods:
        pod_ns = pod.get("metadata", {}).get("namespace", "")
        if pod_ns not in mesh_ns:
            continue

        pod_name = pod.get("metadata", {}).get("name", "unknown")
        containers = [c.get("name", "") for c in pod.get("spec", {}).get("containers", [])]

        if "istio-proxy" not in containers:
            annotations = pod.get("metadata", {}).get("annotations", {})
            if annotations.get("sidecar.istio.io/inject") == "false":
                findings["IMPORTANT"].append(
                    f"⚠️  {pod_ns}/{pod_name}: Sidecar injection explicitly disabled "
                    f"— pod bypasses mesh mTLS and authorization policies [K8S-SEC-098]"
                )
            else:
                findings["MODERATE"].append(
                    f"⚠️  {pod_ns}/{pod_name}: Missing istio-proxy sidecar in mesh-enabled namespace "
                    f"— pod not protected by mesh policies [K8S-SEC-098]"
                )

    return True
