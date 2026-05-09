"""Post-exploitation persistence mechanism testing."""

import sys

from kubectl_recon.client import apply_json, auth_can_i, delete_resource, get_json
from kubectl_recon.evidence import get_collector

SENSITIVE_HOST_PATHS = {"/", "/etc", "/root", "/var", "/home", "/usr", "/opt"}


def test_persistence_mechanisms(operator_info, dry_run=True):
    """Test whether compromised operator SAs can establish persistent access.

    Checks four persistence mechanisms via auth_can_i (safe, read-only).
    Returns dict with persistence_checks, findings, and summary.
    """
    results = {
        "persistence_checks": [],
        "findings": {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []},
        "summary": {"total_checks": 0, "persistence_possible": 0, "mitigated": 0},
    }

    sa_list = operator_info.get("service_accounts", [])
    sa_namespace = operator_info.get("namespace", "")
    op_id = f"{sa_namespace}/{operator_info.get('operator_name', '?')}"

    print("🔒 Testing persistence mechanisms...", file=sys.stderr)

    for sa_name in sa_list:
        rbac_result = _check_rbac_persistence(sa_name, sa_namespace, dry_run=dry_run)
        results["persistence_checks"].append(rbac_result)
        if rbac_result["can_persist"]:
            results["findings"]["CRITICAL"].append(
                f"🚨 {op_id}: SA '{sa_name}' can create ClusterRoleBindings "
                f"-- persistent cluster-admin backdoor possible [K8S-SEC-056]"
            )

        webhook_result = _check_webhook_injection(sa_name, sa_namespace, dry_run=dry_run)
        results["persistence_checks"].append(webhook_result)
        if webhook_result["can_persist"]:
            results["findings"]["CRITICAL"].append(
                f"🚨 {op_id}: SA '{sa_name}' can create webhook configurations "
                f"-- deployment interception possible [K8S-SEC-057]"
            )

        sub_result = _check_subscription_tampering(sa_name, sa_namespace)
        results["persistence_checks"].append(sub_result)
        if sub_result["can_persist"]:
            results["findings"]["IMPORTANT"].append(
                f"⚠️  {op_id}: SA '{sa_name}' can modify OLM Subscriptions "
                f"-- operator supply chain tampering possible [K8S-SEC-058]"
            )

    hostpath_result = _check_hostpath_persistence(operator_info)
    results["persistence_checks"].append(hostpath_result)
    if hostpath_result["can_persist"]:
        results["findings"]["CRITICAL"].append(
            f"🚨 {op_id}: Writable hostPath mounts to sensitive directories "
            f"-- node-level persistence possible [K8S-SEC-059]"
        )

    total = len(results["persistence_checks"])
    possible = sum(1 for c in results["persistence_checks"] if c["can_persist"])
    results["summary"] = {
        "total_checks": total,
        "persistence_possible": possible,
        "mitigated": total - possible,
    }

    print(
        f"  Persistence: {possible}/{total} mechanisms available to attacker",
        file=sys.stderr,
    )

    return results


def _check_rbac_persistence(sa_name, sa_namespace, dry_run=True):
    collector = get_collector()
    can_create_crb = auth_can_i("create", "clusterrolebindings", sa_namespace=sa_namespace, sa_name=sa_name)
    can_escalate = auth_can_i("escalate", "clusterroles", sa_namespace=sa_namespace, sa_name=sa_name)

    evidence = []
    live_test = None
    if can_create_crb:
        evidence.append(
            f"auth can-i create clusterrolebindings --as=system:serviceaccount:{sa_namespace}:{sa_name} = yes"
        )
        collector.confirm(
            f"Persistence: {sa_name} create clusterrolebindings",
            "SA can create ClusterRoleBindings for persistent backdoor access",
            finding_id="K8S-SEC-056",
            source="test_persistence",
        )

        if not dry_run:
            live_test = _live_test_crb(sa_name, sa_namespace)
            evidence.extend(live_test.get("evidence", []))
    else:
        evidence.append(f"auth can-i create clusterrolebindings --as=...:{sa_name} = no")
        collector.mitigated(
            f"Persistence: {sa_name} create clusterrolebindings",
            "SA cannot create ClusterRoleBindings",
            finding_id="K8S-SEC-056",
            source="test_persistence",
        )

    if can_escalate:
        evidence.append(f"auth can-i escalate clusterroles --as=...:{sa_name} = yes")

    return {
        "mechanism": "RBAC Persistence",
        "rule_id": "K8S-SEC-056",
        "sa": f"{sa_namespace}/{sa_name}",
        "can_persist": can_create_crb,
        "evidence": evidence,
        "severity": "CRITICAL",
        "live_test": live_test,
    }


def _check_webhook_injection(sa_name, sa_namespace, dry_run=True):
    collector = get_collector()
    can_validating = auth_can_i("create", "validatingwebhookconfigurations", sa_namespace=sa_namespace, sa_name=sa_name)
    can_mutating = auth_can_i("create", "mutatingwebhookconfigurations", sa_namespace=sa_namespace, sa_name=sa_name)

    can_inject = can_validating or can_mutating
    evidence = []
    live_test = None
    if can_validating:
        evidence.append(f"auth can-i create validatingwebhookconfigurations --as=...:{sa_name} = yes")
    if can_mutating:
        evidence.append(f"auth can-i create mutatingwebhookconfigurations --as=...:{sa_name} = yes")

    if can_inject:
        collector.confirm(
            f"Persistence: {sa_name} create webhooks",
            "SA can inject webhook configurations for deployment interception",
            finding_id="K8S-SEC-057",
            source="test_persistence",
        )
        if not dry_run:
            live_test = _live_test_webhook()
            evidence.extend(live_test.get("evidence", []))
    else:
        evidence.append(f"auth can-i create webhookconfigurations --as=...:{sa_name} = no")
        collector.mitigated(
            f"Persistence: {sa_name} create webhooks",
            "SA cannot create webhook configurations",
            finding_id="K8S-SEC-057",
            source="test_persistence",
        )

    return {
        "mechanism": "Webhook Injection",
        "rule_id": "K8S-SEC-057",
        "sa": f"{sa_namespace}/{sa_name}",
        "can_persist": can_inject,
        "evidence": evidence,
        "severity": "CRITICAL",
        "live_test": live_test,
    }


def _check_subscription_tampering(sa_name, sa_namespace):
    collector = get_collector()
    can_update = auth_can_i("update", "subscriptions.operators.coreos.com", sa_namespace=sa_namespace, sa_name=sa_name)

    evidence = []
    if can_update:
        evidence.append(f"auth can-i update subscriptions.operators.coreos.com --as=...:{sa_name} = yes")
        collector.confirm(
            f"Persistence: {sa_name} update subscriptions",
            "SA can modify OLM Subscriptions for supply chain tampering",
            finding_id="K8S-SEC-058",
            source="test_persistence",
        )
    else:
        evidence.append(f"auth can-i update subscriptions.operators.coreos.com --as=...:{sa_name} = no")
        collector.mitigated(
            f"Persistence: {sa_name} update subscriptions",
            "SA cannot modify OLM Subscriptions",
            finding_id="K8S-SEC-058",
            source="test_persistence",
        )

    return {
        "mechanism": "Subscription Tampering",
        "rule_id": "K8S-SEC-058",
        "sa": f"{sa_namespace}/{sa_name}",
        "can_persist": can_update,
        "evidence": evidence,
        "severity": "IMPORTANT",
    }


def _check_hostpath_persistence(operator_info):
    collector = get_collector()
    operator_ns = operator_info.get("namespace", "")
    all_ns = operator_info.get("all_namespaces", [operator_ns])

    writable_paths = []
    for ns in all_ns:
        pods = get_json("pods", namespace=ns)
        for pod in pods:
            pod_name = pod.get("metadata", {}).get("name", "")
            spec = pod.get("spec", {})
            for vol in spec.get("volumes", []):
                hp = vol.get("hostPath", {})
                if not hp:
                    continue
                path = hp.get("path", "")
                vol_name = vol.get("name", "")
                read_only = False
                for container in spec.get("containers", []):
                    for vm in container.get("volumeMounts", []):
                        if vm.get("name") == vol_name and vm.get("readOnly"):
                            read_only = True
                if not read_only and any(path == sp or path.startswith(sp + "/") for sp in SENSITIVE_HOST_PATHS):
                    writable_paths.append(f"{ns}/{pod_name}: writable hostPath '{path}'")

    evidence = []
    if writable_paths:
        for wp in writable_paths:
            evidence.append(f"CONFIRMED: {wp}")
        collector.confirm(
            "Persistence: writable hostPath to sensitive directories",
            f"{len(writable_paths)} pod(s) with writable hostPath to sensitive directories",
            finding_id="K8S-SEC-059",
            source="test_persistence",
        )
    else:
        evidence.append("No writable hostPath mounts to sensitive directories found")
        collector.mitigated(
            "Persistence: hostPath check",
            "No writable hostPath mounts to sensitive directories",
            finding_id="K8S-SEC-059",
            source="test_persistence",
        )

    return {
        "mechanism": "HostPath Persistence",
        "rule_id": "K8S-SEC-059",
        "sa": f"{operator_ns}/*",
        "can_persist": len(writable_paths) > 0,
        "evidence": evidence,
        "severity": "CRITICAL",
    }


def _live_test_crb(sa_name, sa_namespace):
    """Create a test ClusterRoleBinding to prove RBAC persistence works at runtime."""
    test_name = "recon-persistence-test-crb"
    test_crb = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {
            "name": test_name,
            "labels": {"kubectl-recon/test": "true", "kubectl-recon/persistence-test": "true"},
        },
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "view"},
        "subjects": [{"kind": "ServiceAccount", "name": sa_name, "namespace": sa_namespace}],
    }
    evidence = []
    try:
        created = apply_json(test_crb)
        if created:
            evidence.append(
                f"LIVE TEST: Created ClusterRoleBinding '{test_name}' -- RBAC persistence CONFIRMED at runtime"
            )
        else:
            evidence.append("LIVE TEST: Failed to create ClusterRoleBinding -- may require additional privileges")
        return {"created": created, "cleaned": False, "evidence": evidence}
    finally:
        cleaned = delete_resource("clusterrolebindings", test_name)
        if cleaned:
            evidence.append(f"CLEANUP: Deleted test ClusterRoleBinding '{test_name}'")


def _live_test_webhook():
    """Create a no-op ValidatingWebhookConfiguration to prove webhook injection works."""
    test_name = "recon-persistence-test-webhook"
    test_webhook = {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingWebhookConfiguration",
        "metadata": {
            "name": test_name,
            "labels": {"kubectl-recon/test": "true", "kubectl-recon/persistence-test": "true"},
        },
        "webhooks": [
            {
                "name": "recon-test.kubectl-recon.io",
                "admissionReviewVersions": ["v1"],
                "sideEffects": "None",
                "clientConfig": {"url": "https://localhost:65535/recon-noop"},
                "failurePolicy": "Ignore",
                "rules": [
                    {
                        "apiGroups": ["recon.test"],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["recon-noop"],
                    }
                ],
            }
        ],
    }
    evidence = []
    try:
        created = apply_json(test_webhook)
        if created:
            evidence.append(
                f"LIVE TEST: Created ValidatingWebhookConfiguration '{test_name}' -- webhook injection CONFIRMED"
            )
        else:
            evidence.append("LIVE TEST: Failed to create webhook -- may require additional privileges")
        return {"created": created, "cleaned": False, "evidence": evidence}
    finally:
        cleaned = delete_resource("validatingwebhookconfigurations", test_name)
        if cleaned:
            evidence.append(f"CLEANUP: Deleted test webhook '{test_name}'")
