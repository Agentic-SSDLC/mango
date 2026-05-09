"""Network policy, PSA, and SCC scanning."""

from kubectl_recon.client import get_json, get_single_json
from kubectl_recon.security import PERMISSIVE_SCCS


def scan_network_policies(namespace=None, all_namespaces=False):
    """Scan for missing or incomplete NetworkPolicy coverage."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    policies = get_json("networkpolicies", namespace=namespace, all_namespaces=all_namespaces)

    ns_scope = namespace or "default"
    if all_namespaces:
        ns_scope = "cluster"

    if not policies:
        findings["MODERATE"].append(f"⚠️  {ns_scope}: No NetworkPolicies found - All pod-to-pod traffic is unrestricted")
    else:
        has_default_deny = False
        for pol in policies:
            selector = pol.get("spec", {}).get("podSelector", {})
            if not selector.get("matchLabels") and not selector.get("matchExpressions"):
                has_default_deny = True
                break
        if not has_default_deny:
            findings["MODERATE"].append(
                f"⚠️  {ns_scope}: No default-deny NetworkPolicy - Pods without matching policies have unrestricted access"
            )

    summary_parts = []
    if findings["MODERATE"]:
        summary_parts.append(f"{len(findings['MODERATE'])} network policy issue(s)")
    else:
        summary_parts.append("NetworkPolicy coverage OK")

    summary = f"--- NETWORK POLICY SCAN ---\n{', '.join(summary_parts)}\n"
    return summary, findings, None


def scan_psa_labels(namespace=None, all_namespaces=False):
    """Check Pod Security Admission labels on namespaces."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    namespaces_to_check = []
    if all_namespaces:
        ns_list = get_json("namespaces")
        for ns in ns_list:
            name = ns.get("metadata", {}).get("name", "")
            if not name.startswith("kube-") and name not in ["default"]:
                namespaces_to_check.append(ns)
    else:
        ns_name = namespace or "default"
        ns_obj = get_single_json("namespace", ns_name)
        if ns_obj:
            namespaces_to_check.append(ns_obj)

    for ns in namespaces_to_check:
        name = ns.get("metadata", {}).get("name", "unknown")
        labels = ns.get("metadata", {}).get("labels", {})
        enforce = labels.get("pod-security.kubernetes.io/enforce", "")

        if not enforce:
            findings["IMPORTANT"].append(
                f"⚠️  {name}: No Pod Security Admission enforce label - No PSA enforcement on this namespace"
            )
        elif enforce == "privileged":
            findings["MODERATE"].append(
                f"⚠️  {name}: Pod Security Admission enforce='privileged' - Effectively no PSA restriction"
            )
        elif enforce == "baseline":
            findings["LOW"].append(
                f"ℹ️  {name}: Pod Security Admission enforce='baseline' - Consider upgrading to 'restricted'"
            )

    total = sum(len(v) for v in findings.values())
    summary = "--- POD SECURITY ADMISSION SCAN ---\n"
    if total:
        summary += f"Found {total} PSA issue(s)\n"
    else:
        summary += "PSA labels OK\n"
    return summary, findings, None


def scan_scc_usage(namespace=None, all_namespaces=False, pods_cache=None):
    """Check which OpenShift SCCs pods are using (skips silently on vanilla K8s)."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    if pods_cache is not None:
        pods = pods_cache
    else:
        pods = get_json("pods", namespace=namespace, all_namespaces=all_namespaces)

    scc_counts = {}
    has_scc = False

    for pod in pods:
        annotations = pod.get("metadata", {}).get("annotations", {})
        scc = annotations.get("openshift.io/scc", "")
        if not scc:
            continue

        has_scc = True
        scc_counts[scc] = scc_counts.get(scc, 0) + 1
        pod_ns = pod.get("metadata", {}).get("namespace", "unknown")
        pod_name = pod.get("metadata", {}).get("name", "unknown")
        pod_id = f"{pod_ns}/{pod_name}"

        severity = PERMISSIVE_SCCS.get(scc)
        if severity == "CRITICAL":
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: Using SCC '{scc}' - Grants full host access and elevated privileges"
            )
        elif severity == "IMPORTANT":
            findings["IMPORTANT"].append(f"⚠️  {pod_id}: Using SCC '{scc}' - Relaxed security constraints")
        elif severity == "MODERATE":
            findings["MODERATE"].append(f"⚠️  {pod_id}: Using SCC '{scc}' - Grants some elevated network access")

    if not has_scc:
        return "", findings, None

    total = sum(len(v) for v in findings.values())
    summary = "--- OPENSHIFT SCC SCAN ---\n"
    summary += f"SCC usage: {', '.join(f'{scc}({n})' for scc, n in sorted(scc_counts.items()))}\n"
    if total:
        summary += f"Found {total} permissive SCC issue(s)\n"
    else:
        summary += "All pods using restricted SCCs\n"
    return summary, findings, None
