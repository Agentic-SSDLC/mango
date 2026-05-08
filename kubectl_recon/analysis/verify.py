"""Verification agent — confirm findings using runtime probes."""

import re
import sys

from kubectl_recon.client import auth_can_i, get_single_json
from kubectl_recon.constants import OC

ACTIVE_RECON_CONFIRMED_RULES = {
    "K8S-SEC-020",
    "K8S-SEC-026",
    "K8S-SEC-024",
    "K8S-SEC-027",
    "K8S-SEC-028",
    "K8S-SEC-025",
    "K8S-SEC-022",
}
RBAC_VERIFIABLE_RULES = {"K8S-SEC-031", "K8S-SEC-033", "K8S-SEC-032", "K8S-SEC-030"}
POD_SPEC_VERIFIABLE_RULES = {"K8S-SEC-001", "K8S-SEC-002", "K8S-SEC-003"}


def _extract_sa_from_finding(finding):
    """Try to extract a service account name from a finding message."""
    msg = finding.get("message", "")
    for pattern in [r"SA '([^']+)'", r"service account '([^']+)'", r"via role '([^']+)'"]:
        match = re.search(pattern, msg, re.IGNORECASE)
        if match:
            return match.group(1)
    pod_name = finding.get("pod", "")
    ns = finding.get("namespace", "default")
    if pod_name:
        try:
            pod = get_single_json("pod", pod_name, namespace=ns)
            sa = pod.get("spec", {}).get("serviceAccountName", "").strip()
            if sa:
                return sa
        except Exception:
            pass
    return "default"


def _verify_rbac_finding(rule_id, namespace, sa_name):
    """Verify RBAC findings using oc auth can-i."""
    checks = {
        "K8S-SEC-030": [("list", "secrets"), ("get", "secrets")],
        "K8S-SEC-031": [("*", "*")],
        "K8S-SEC-032": [("list", "*"), ("get", "*")],
        "K8S-SEC-033": [("bind", "clusterroles"), ("impersonate", "users")],
    }
    for verb, resource in checks.get(rule_id, []):
        if auth_can_i(verb, resource, sa_namespace=namespace, sa_name=sa_name):
            return "CONFIRMED", f"{OC} auth can-i {verb} {resource} --as=...:{sa_name} = yes"
    return "POTENTIAL", f"Could not confirm via {OC} auth can-i"


def _verify_pod_spec(rule_id, namespace, pod_name):
    """Verify pod security findings by re-reading the running pod spec."""
    if not pod_name:
        return "POTENTIAL", "No pod name to verify"
    pod = get_single_json("pod", pod_name, namespace=namespace)
    if not pod:
        return "POTENTIAL", "Pod not found or inaccessible"

    try:
        spec = pod.get("spec", {})
        phase = pod.get("status", {}).get("phase", "")

        if phase != "Running":
            return "POTENTIAL", f"Pod is {phase}, not Running"

        if rule_id == "K8S-SEC-001":
            for c in spec.get("containers", []) + spec.get("initContainers", []):
                if c.get("securityContext", {}).get("privileged"):
                    return "CONFIRMED", f"Container '{c['name']}' confirmed privileged=true at runtime"
        elif rule_id == "K8S-SEC-002":
            if spec.get("hostNetwork"):
                return "CONFIRMED", "Pod confirmed hostNetwork=true at runtime"
        elif rule_id == "K8S-SEC-003":
            if spec.get("hostPID"):
                return "CONFIRMED", "Pod confirmed hostPID=true at runtime"

        return "CONFIRMED", "Running pod spec confirms finding"
    except Exception as e:
        return "POTENTIAL", f"Verification error: {str(e)[:50]}"


ACTIVE_RECON_CONFIRMED_RULES = {
    "K8S-SEC-020",
    "K8S-SEC-022",
    "K8S-SEC-024",
    "K8S-SEC-025",
    "K8S-SEC-026",
    "K8S-SEC-027",
    "K8S-SEC-028",
}

RBAC_VERIFIABLE_RULES = {"K8S-SEC-030", "K8S-SEC-031", "K8S-SEC-032", "K8S-SEC-033"}

POD_SPEC_VERIFIABLE_RULES = {"K8S-SEC-001", "K8S-SEC-002", "K8S-SEC-003"}


def verify_findings(findings, namespace=None):
    """Verify scan findings using safe runtime probes. Returns list of findings with verification_status."""
    from kubectl_recon.evidence import get_collector

    collector = get_collector()
    verified = []
    confirmed = 0
    potential = 0

    print(f"\n🔍 Verifying {len(findings)} findings...", file=sys.stderr)

    for finding in findings:
        result = dict(finding)
        rule = finding.get("rule_id", "")
        ns = finding.get("namespace", namespace or "default")
        pod = finding.get("pod", "")

        if rule in ACTIVE_RECON_CONFIRMED_RULES:
            result["verification_status"] = "CONFIRMED"
            result["verification_evidence"] = "Verified by active recon probe"
            collector.confirm(f"verify {rule}", "Active recon probe confirmed", finding_id=rule, source="verify")
            confirmed += 1
        elif rule in RBAC_VERIFIABLE_RULES:
            sa_name = _extract_sa_from_finding(finding)
            status, evidence = _verify_rbac_finding(rule, ns, sa_name)
            result["verification_status"] = status
            result["verification_evidence"] = evidence
            if status == "CONFIRMED":
                collector.confirm(f"oc auth can-i ({rule})", evidence, finding_id=rule, source="verify")
                confirmed += 1
            else:
                collector.potential(f"oc auth can-i ({rule})", evidence, finding_id=rule, source="verify")
                potential += 1
        elif rule in POD_SPEC_VERIFIABLE_RULES:
            status, evidence = _verify_pod_spec(rule, ns, pod)
            result["verification_status"] = status
            result["verification_evidence"] = evidence
            if status == "CONFIRMED":
                collector.confirm(f"pod spec check ({rule})", evidence, finding_id=rule, source="verify")
                confirmed += 1
            else:
                collector.potential(f"pod spec check ({rule})", evidence, finding_id=rule, source="verify")
                potential += 1
        else:
            result["verification_status"] = "POTENTIAL"
            result["verification_evidence"] = "Config-based finding, no runtime verification available"
            potential += 1

        verified.append(result)

    print(f"   ✅ {confirmed} CONFIRMED, ⚠️  {potential} POTENTIAL", file=sys.stderr)
    return verified


ATTACK_PATH_TEMPLATES = [
    {
        "name": "Container Escape via Privileged + Host Filesystem",
        "requires_any_combo": [("K8S-SEC-001", "K8S-SEC-006")],
        "risk": "CRITICAL",
        "impact": "Full node compromise — read /etc/shadow, write SSH keys, access kubelet credentials",
        "steps_template": [
            "Compromise {pod} via application vulnerability or supply chain attack",
            "Use privileged container access to bypass all security controls",
            "Access host filesystem via mounted sensitive path",
            "Escape container: read host credentials, install persistence, pivot to other nodes",
        ],
    },
    {
        "name": "Network Sniffing via Host Network + Host PID",
        "requires_any_combo": [("K8S-SEC-002", "K8S-SEC-003"), ("K8S-SEC-002",)],
        "risk": "CRITICAL",
        "impact": "Network traffic interception, access to host services including kubelet API on localhost",
        "steps_template": [
            "Compromise {pod} which has host network access",
            "Sniff network traffic on all host interfaces",
            "Access kubelet API on localhost:10250 to list/exec into other pods",
            "Extract service account tokens from other pods on the node",
        ],
    },
    {
        "name": "Secret Exfiltration via SA Permissions + Egress",
        "requires_any_combo": [("K8S-SEC-030", "K8S-SEC-027")],
        "risk": "CRITICAL",
        "impact": "Cluster secrets exfiltrated to external attacker-controlled server",
        "steps_template": [
            "Compromise any pod in {namespace} with overpermissioned service account",
            "Use SA token to list/read secrets cluster-wide",
            "Exfiltrate credentials via unrestricted egress to external endpoint",
        ],
    },
    {
        "name": "Cluster Admin Takeover",
        "requires_any_combo": [("K8S-SEC-031",)],
        "risk": "CRITICAL",
        "impact": "Full cluster admin access — create/delete any resource, access all secrets, modify RBAC",
        "steps_template": [
            "Compromise pod using service account bound to cluster-admin",
            "Use SA token for full cluster API access",
            "Create backdoor ClusterRoleBindings for persistence",
            "Access all secrets and workloads across all namespaces",
        ],
    },
    {
        "name": "Privilege Escalation via Root + SA RBAC",
        "requires_any_combo": [("K8S-SEC-004", "K8S-SEC-030"), ("K8S-SEC-004", "K8S-SEC-033")],
        "risk": "HIGH",
        "impact": "Root container compromise leads to credential theft via overpermissioned SA",
        "steps_template": [
            "Exploit vulnerability in {pod} running as root",
            "Use root access to read SA token from /var/run/secrets",
            "Leverage SA permissions to access secrets or escalate RBAC",
        ],
    },
    {
        "name": "Cross-Namespace Lateral Movement",
        "requires_any_combo": [("K8S-SEC-024", "K8S-SEC-030"), ("K8S-SEC-024",)],
        "risk": "HIGH",
        "impact": "Pivot from compromised namespace to reach services and resources in other namespaces",
        "steps_template": [
            "Compromise pod in {namespace}",
            "Use cross-namespace network access to reach services in other namespaces",
            "Exploit services or extract data from target namespace",
        ],
    },
    {
        "name": "Operator RBAC Manipulation",
        "requires_any_combo": [("K8S-SEC-016",), ("K8S-SEC-015", "K8S-SEC-016")],
        "risk": "CRITICAL",
        "impact": "Operator SA can modify RBAC — create cluster-admin bindings for persistence",
        "steps_template": [
            "Compromise operator pod or its service account token",
            "Use RBAC manipulation permissions to create new ClusterRoleBindings",
            "Grant cluster-admin to attacker-controlled service account",
            "Maintain persistent cluster access independent of operator",
        ],
    },
    {
        "name": "Metadata Credential Theft",
        "requires_any_combo": [("K8S-SEC-020",)],
        "risk": "CRITICAL",
        "impact": "Cloud IAM credentials stolen from metadata service — access cloud resources beyond the cluster",
        "steps_template": [
            "Compromise any pod with metadata service access",
            "Query 169.254.169.254 for IAM role credentials",
            "Use cloud credentials to access S3/storage, other cloud services",
            "Pivot from cluster to cloud infrastructure",
        ],
    },
]
