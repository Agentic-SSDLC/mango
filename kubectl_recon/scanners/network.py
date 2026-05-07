"""Network policy, PSA, and SCC scanning."""

import json
import subprocess
import sys
from kubectl_recon.constants import OC, PERMISSIVE_SCCS


def scan_network_policies(namespace=None, all_namespaces=False):
    """Scan for missing or incomplete NetworkPolicy coverage."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}

    try:
        cmd = [OC, "get", "networkpolicies", "-o", "json"]
        if all_namespaces:
            cmd.append("--all-namespaces")
        elif namespace:
            cmd.extend(["-n", namespace])
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        policies = json.loads(output).get("items", [])
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError) as e:
        return "", findings, f"Could not fetch NetworkPolicies: {e}"

    ns_scope = namespace or "default"
    if all_namespaces:
        ns_scope = "cluster"

    if not policies:
        findings["MEDIUM"].append(
            f"⚠️  {ns_scope}: No NetworkPolicies found - All pod-to-pod traffic is unrestricted"
        )
    else:
        has_default_deny = False
        for pol in policies:
            selector = pol.get("spec", {}).get("podSelector", {})
            if not selector.get("matchLabels") and not selector.get("matchExpressions"):
                has_default_deny = True
                break
        if not has_default_deny:
            findings["MEDIUM"].append(
                f"⚠️  {ns_scope}: No default-deny NetworkPolicy - Pods without matching policies have unrestricted access"
            )

    summary_parts = []
    if findings["MEDIUM"]:
        summary_parts.append(f"{len(findings['MEDIUM'])} network policy issue(s)")
    else:
        summary_parts.append("NetworkPolicy coverage OK")

    summary = f"--- NETWORK POLICY SCAN ---\n{', '.join(summary_parts)}\n"
    return summary, findings, None


def scan_psa_labels(namespace=None, all_namespaces=False):
    """Check Pod Security Admission labels on namespaces."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}

    namespaces_to_check = []
    if all_namespaces:
        try:
            cmd = [OC, "get", "namespaces", "-o", "json"]
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
            ns_list = json.loads(output).get("items", [])
            for ns in ns_list:
                name = ns.get("metadata", {}).get("name", "")
                if not name.startswith("kube-") and name not in ["default"]:
                    namespaces_to_check.append(ns)
        except (subprocess.CalledProcessError, json.JSONDecodeError, OSError) as e:
            return "", findings, f"Could not fetch namespaces: {e}"
    else:
        ns_name = namespace or "default"
        try:
            cmd = [OC, "get", "namespace", ns_name, "-o", "json"]
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
            namespaces_to_check.append(json.loads(output))
        except (subprocess.CalledProcessError, json.JSONDecodeError, OSError) as e:
            return "", findings, f"Could not fetch namespace {ns_name}: {e}"

    for ns in namespaces_to_check:
        name = ns.get("metadata", {}).get("name", "unknown")
        labels = ns.get("metadata", {}).get("labels", {})
        enforce = labels.get("pod-security.kubernetes.io/enforce", "")

        if not enforce:
            findings["HIGH"].append(
                f"⚠️  {name}: No Pod Security Admission enforce label - No PSA enforcement on this namespace"
            )
        elif enforce == "privileged":
            findings["MEDIUM"].append(
                f"⚠️  {name}: Pod Security Admission enforce='privileged' - Effectively no PSA restriction"
            )
        elif enforce == "baseline":
            findings["LOW"].append(
                f"ℹ️  {name}: Pod Security Admission enforce='baseline' - Consider upgrading to 'restricted'"
            )

    total = sum(len(v) for v in findings.values())
    summary = f"--- POD SECURITY ADMISSION SCAN ---\n"
    if total:
        summary += f"Found {total} PSA issue(s)\n"
    else:
        summary += "PSA labels OK\n"
    return summary, findings, None


def scan_scc_usage(namespace=None, all_namespaces=False, pods_cache=None):
    """Check which OpenShift SCCs pods are using (skips silently on vanilla K8s)."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}

    if pods_cache is not None:
        pods = pods_cache
    else:
        try:
            cmd = [OC, "get", "pods", "-o", "json"]
            if all_namespaces:
                cmd.append("--all-namespaces")
            elif namespace:
                cmd.extend(["-n", namespace])
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
            pods = json.loads(output).get("items", [])
        except (subprocess.CalledProcessError, json.JSONDecodeError, OSError) as e:
            return "", findings, f"Could not fetch pods: {e}"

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
        elif severity == "HIGH":
            findings["HIGH"].append(
                f"⚠️  {pod_id}: Using SCC '{scc}' - Relaxed security constraints"
            )
        elif severity == "MEDIUM":
            findings["MEDIUM"].append(
                f"⚠️  {pod_id}: Using SCC '{scc}' - Grants some elevated network access"
            )

    if not has_scc:
        return "", findings, None

    total = sum(len(v) for v in findings.values())
    summary = f"--- OPENSHIFT SCC SCAN ---\n"
    summary += f"SCC usage: {', '.join(f'{scc}({n})' for scc, n in sorted(scc_counts.items()))}\n"
    if total:
        summary += f"Found {total} permissive SCC issue(s)\n"
    else:
        summary += "All pods using restricted SCCs\n"
    return summary, findings, None


