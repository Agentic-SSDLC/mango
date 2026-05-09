"""Multi-tenancy isolation assessment scanner."""

import json
import random
import sys

from kubectl_recon.client import (
    apply_json,
    auth_can_i,
    delete_pod,
    delete_resource,
    exec_in_pod,
    get_json,
    get_single_json,
    run_pod,
    wait_for_pod,
)

DEFAULT_RECON_IMAGE = "alpine/curl:latest"

SYSTEM_NS_PREFIXES = ("kube-", "openshift-")
SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "default"}

DANGEROUS_ANNOTATIONS = {
    "nginx.ingress.kubernetes.io/configuration-snippet",
    "nginx.ingress.kubernetes.io/server-snippet",
    "nginx.ingress.kubernetes.io/auth-url",
    "nginx.ingress.kubernetes.io/auth-signin",
    "nginx.ingress.kubernetes.io/auth-snippet",
}

ISOLATION_RESOURCES = [
    ("get", "secrets"),
    ("get", "configmaps"),
    ("list", "pods"),
    ("create", "pods/exec"),
    ("get", "serviceaccounts/token"),
    ("create", "deployments"),
]


def _is_system_namespace(ns):
    if ns in SYSTEM_NAMESPACES:
        return True
    return any(ns.startswith(prefix) for prefix in SYSTEM_NS_PREFIXES)


def _discover_tenant_namespaces(target_ns, explicit_list=None, all_namespaces=False):
    if explicit_list:
        return [ns for ns in explicit_list if ns != target_ns]

    namespaces = get_json("namespaces")
    discovered = []
    for ns_obj in namespaces:
        name = ns_obj.get("metadata", {}).get("name", "")
        if not name or name == target_ns:
            continue
        if all_namespaces or not _is_system_namespace(name):
            discovered.append(name)

    if len(discovered) > 20:
        print(
            f"   ⚠️  {len(discovered)} tenant namespaces discovered, capping at 20. "
            "Use --tenant-namespaces for explicit list.",
            file=sys.stderr,
        )
        discovered = discovered[:20]
    return discovered


def _has_custom_bindings(sa_name, namespace):
    role_bindings = get_json("rolebindings", namespace=namespace)
    cluster_role_bindings = get_json("clusterrolebindings")
    sa_ref = f"system:serviceaccount:{namespace}:{sa_name}"

    for rb in role_bindings + cluster_role_bindings:
        for subject in rb.get("subjects", []):
            if subject.get("kind") == "ServiceAccount" and subject.get("name") == sa_name:
                subj_ns = subject.get("namespace", namespace)
                if subj_ns == namespace:
                    role_ref = rb.get("roleRef", {}).get("name", "")
                    if role_ref not in ("system:basic-user", "system:deployer", "system:image-builder", "system:image-puller"):
                        return True
    return False


def scan_sa_isolation_matrix(target_ns, tenant_namespaces):
    """Test cross-namespace resource access for every SA in each tenant namespace."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    all_ns = [target_ns] + tenant_namespaces
    matrix = {}
    failures = []

    print(f"\n   🔍 SA Isolation Matrix: testing {len(all_ns)} namespace(s)...", file=sys.stderr)

    for src_ns in all_ns:
        sas = get_json("serviceaccounts", namespace=src_ns)
        for sa_obj in sas:
            sa_name = sa_obj.get("metadata", {}).get("name", "")
            if not sa_name:
                continue
            if sa_name == "default" and not _has_custom_bindings(sa_name, src_ns):
                continue

            for dst_ns in all_ns:
                if dst_ns == src_ns:
                    continue

                row_key = (src_ns, sa_name, dst_ns)
                access = {}
                for verb, resource in ISOLATION_RESOURCES:
                    can = auth_can_i(verb, resource, sa_namespace=src_ns, sa_name=sa_name, target_namespace=dst_ns)
                    short = resource.split("/")[0]
                    access[short] = can

                matrix[row_key] = access

                accessible = [r for r, v in access.items() if v]
                if not accessible:
                    continue

                failures.append({"sa_ns": src_ns, "sa_name": sa_name, "target_ns": dst_ns, "resources": accessible})

                if "secrets" in accessible or "pods" in accessible:
                    findings["CRITICAL"].append(
                        f"🚨 {src_ns}/{sa_name}: Cross-tenant resource access to {dst_ns} "
                        f"— can access: {', '.join(accessible)} [K8S-SEC-084]"
                    )
                else:
                    findings["IMPORTANT"].append(
                        f"⚠️  {src_ns}/{sa_name}: Cross-tenant resource access to {dst_ns} "
                        f"— can access: {', '.join(accessible)} [K8S-SEC-084]"
                    )

    matrix_text = _format_isolation_matrix(matrix, all_ns)
    total_failures = len(failures)

    summary = "--- SA ISOLATION MATRIX ---\n"
    if total_failures:
        summary += f"ISOLATION FAILURES: {total_failures} cross-tenant access path(s) found\n"
    else:
        summary += "All tenant SAs properly isolated\n"
    summary += matrix_text

    return summary, findings, None


def _format_isolation_matrix(matrix, all_ns):
    if not matrix:
        return "\nNo SAs tested (all default SAs without custom bindings)\n"

    lines = ["\n=== TENANT ISOLATION MATRIX ===\n"]
    current_sa = None

    for (src_ns, sa_name, dst_ns), access in sorted(matrix.items()):
        sa_key = f"{src_ns}/{sa_name}"
        if sa_key != current_sa:
            if current_sa:
                lines.append("")
            lines.append(f"SA: {sa_key}")
            current_sa = sa_key

        parts = []
        for resource in ["secrets", "configmaps", "pods", "deployments", "serviceaccounts"]:
            val = access.get(resource, False)
            tag = "YES" if val else "NO"
            parts.append(f"{resource}={tag}")
        has_exec = access.get("pods", False)
        parts_str = "  ".join(parts)
        suffix = "  <- CRITICAL" if any(access.get(r, False) for r in ["secrets", "pods"]) else ""
        lines.append(f"  -> {dst_ns}:  {parts_str}{suffix}")

    lines.append("")
    return "\n".join(lines)


def scan_webhook_tenant_scope(tenant_namespaces):
    """Check if webhooks from tenant namespaces apply cluster-wide."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    tenant_set = set(tenant_namespaces)

    for wh_type, severity_label in [("mutatingwebhookconfigurations", "Mutating"), ("validatingwebhookconfigurations", "Validating")]:
        webhooks = get_json(wh_type)
        for wh in webhooks:
            wh_name = wh.get("metadata", {}).get("name", "unknown")
            for hook in wh.get("webhooks", []):
                hook_name = hook.get("name", wh_name)
                svc = hook.get("clientConfig", {}).get("service", {})
                svc_ns = svc.get("namespace", "")
                if not svc_ns or _is_system_namespace(svc_ns):
                    continue
                if svc_ns not in tenant_set:
                    continue

                ns_selector = hook.get("namespaceSelector")
                is_cluster_wide = not ns_selector or (
                    not ns_selector.get("matchLabels") and not ns_selector.get("matchExpressions")
                )

                if not is_cluster_wide:
                    continue

                if severity_label == "Mutating":
                    findings["CRITICAL"].append(
                        f"🚨 {svc_ns}: {severity_label}Webhook '{hook_name}' has cluster-wide tenant scope "
                        f"— can mutate pods in all namespaces [K8S-SEC-087]"
                    )
                else:
                    findings["IMPORTANT"].append(
                        f"⚠️  {svc_ns}: {severity_label}Webhook '{hook_name}' has cluster-wide tenant scope "
                        f"— can block deployments in all namespaces [K8S-SEC-087]"
                    )

    total = sum(len(v) for v in findings.values())
    summary = "--- WEBHOOK TENANT SCOPE ---\n"
    if total:
        summary += f"Found {total} cross-tenant webhook scope issue(s)\n"
    else:
        summary += "All webhooks properly scoped\n"
    return summary, findings, None


def scan_resource_quotas(tenant_namespaces):
    """Check ResourceQuota and LimitRange for each tenant namespace."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    for ns in tenant_namespaces:
        quotas = get_json("resourcequotas", namespace=ns)
        if not quotas:
            findings["MODERATE"].append(
                f"⚠️  {ns}: No ResourceQuota configured — resource exhaustion possible [K8S-SEC-088]"
            )
        else:
            for quota in quotas:
                hard = quota.get("spec", {}).get("hard", {})
                missing = []
                for key in ["requests.cpu", "requests.memory", "limits.cpu", "limits.memory", "pods"]:
                    if key not in hard:
                        missing.append(key)
                if missing:
                    findings["LOW"].append(
                        f"ℹ️  {ns}: ResourceQuota missing limits for: {', '.join(missing)} [K8S-SEC-088]"
                    )

        limit_ranges = get_json("limitranges", namespace=ns)
        if not limit_ranges:
            findings["LOW"].append(
                f"ℹ️  {ns}: No LimitRange configured — pods may lack default resource limits [K8S-SEC-089]"
            )

    total = sum(len(v) for v in findings.values())
    summary = "--- RESOURCE QUOTA ANALYSIS ---\n"
    if total:
        summary += f"Found {total} quota/limit issue(s)\n"
    else:
        summary += "All tenant namespaces have ResourceQuotas and LimitRanges\n"
    return summary, findings, None


def scan_node_scheduling_isolation(tenant_namespaces):
    """Check if tenant pods have node scheduling constraints."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    for ns in tenant_namespaces:
        pods = get_json("pods", namespace=ns)
        if not pods:
            continue

        has_constraints = False
        for pod in pods:
            spec = pod.get("spec", {})
            if spec.get("nodeSelector") or spec.get("affinity", {}).get("nodeAffinity"):
                has_constraints = True
                break

        if not has_constraints and pods:
            findings["MODERATE"].append(
                f"⚠️  {ns}: No node scheduling isolation — pods have no nodeSelector or nodeAffinity "
                f"constraints and may co-schedule with other tenants [K8S-SEC-090]"
            )

    total = sum(len(v) for v in findings.values())
    summary = "--- NODE SCHEDULING ISOLATION ---\n"
    if total:
        summary += f"Found {total} node scheduling isolation issue(s)\n"
    else:
        summary += "All tenant namespaces have scheduling constraints\n"
    return summary, findings, None


def scan_data_plane_isolation(tenant_namespaces):
    """Check NetworkPolicy default-deny and cross-tenant allow rules per namespace."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    tenant_set = set(tenant_namespaces)

    for ns in tenant_namespaces:
        policies = get_json("networkpolicies", namespace=ns)

        if not policies:
            findings["IMPORTANT"].append(
                f"⚠️  {ns}: No default-deny NetworkPolicy for tenant — "
                f"all namespaces can reach this tenant's pods [K8S-SEC-093]"
            )
            continue

        has_default_deny = False
        for pol in policies:
            selector = pol.get("spec", {}).get("podSelector", {})
            if not selector.get("matchLabels") and not selector.get("matchExpressions"):
                policy_types = pol.get("spec", {}).get("policyTypes", [])
                if "Ingress" in policy_types or not policy_types:
                    has_default_deny = True
                    break

        if not has_default_deny:
            findings["IMPORTANT"].append(
                f"⚠️  {ns}: No default-deny NetworkPolicy for tenant — "
                f"pods without matching policies have unrestricted ingress [K8S-SEC-093]"
            )

        for pol in policies:
            for ingress_rule in pol.get("spec", {}).get("ingress", []):
                for from_rule in ingress_rule.get("from", []):
                    ns_selector = from_rule.get("namespaceSelector", {})
                    if not ns_selector:
                        continue
                    match_labels = ns_selector.get("matchLabels", {})
                    if not match_labels:
                        findings["MODERATE"].append(
                            f"⚠️  {ns}: NetworkPolicy allows cross-tenant network traffic "
                            f"from all namespaces (empty namespaceSelector) [K8S-SEC-094]"
                        )

    total = sum(len(v) for v in findings.values())
    summary = "--- DATA-PLANE NETWORK ISOLATION ---\n"
    if total:
        summary += f"Found {total} network isolation issue(s)\n"
    else:
        summary += "All tenant namespaces have proper network isolation\n"
    return summary, findings, None


def scan_cross_namespace_references(tenant_namespaces):
    """Scan Ingresses for cross-namespace references and dangerous annotations."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    tenant_set = set(tenant_namespaces)

    for ns in tenant_namespaces:
        ingresses = get_json("ingresses.networking.k8s.io", namespace=ns)
        for ing in ingresses:
            ing_name = ing.get("metadata", {}).get("name", "unknown")
            annotations = ing.get("metadata", {}).get("annotations", {})

            for ann_key in DANGEROUS_ANNOTATIONS:
                if ann_key in annotations:
                    findings["IMPORTANT"].append(
                        f"⚠️  {ns}/{ing_name}: Ingress annotation interference — "
                        f"uses {ann_key} which can affect other tenants sharing the IngressController [K8S-SEC-092]"
                    )

            for rule in ing.get("spec", {}).get("rules", []):
                for path in rule.get("http", {}).get("paths", []):
                    backend = path.get("backend", {})
                    svc = backend.get("service", {})
                    svc_name = svc.get("name", "")
                    if not svc_name:
                        continue

        services = get_json("services", namespace=ns)
        for svc in services:
            svc_name = svc.get("metadata", {}).get("name", "unknown")
            if svc.get("spec", {}).get("type") == "ExternalName":
                external = svc.get("spec", {}).get("externalName", "")
                if ".svc.cluster.local" in external:
                    parts = external.split(".")
                    if len(parts) >= 3:
                        ref_ns = parts[1]
                        if ref_ns in tenant_set and ref_ns != ns:
                            findings["IMPORTANT"].append(
                                f"⚠️  {ns}/{svc_name}: Cross-namespace CRD reference — "
                                f"ExternalName service points to {external} in tenant {ref_ns} [K8S-SEC-091]"
                            )

    total = sum(len(v) for v in findings.values())
    summary = "--- CROSS-NAMESPACE REFERENCES ---\n"
    if total:
        summary += f"Found {total} cross-namespace reference issue(s)\n"
    else:
        summary += "No cross-namespace reference issues found\n"
    return summary, findings, None


def scan_tenant_isolation(namespace, tenant_namespaces=None, all_namespaces=False):
    """Run all passive multi-tenancy isolation checks."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    target_ns = namespace or "default"

    explicit_list = None
    if tenant_namespaces:
        explicit_list = [ns.strip() for ns in tenant_namespaces.split(",") if ns.strip()]

    tenant_ns_list = _discover_tenant_namespaces(target_ns, explicit_list, all_namespaces)

    if not tenant_ns_list:
        return "--- TENANT ISOLATION ---\nNo tenant namespaces discovered\n", findings, None

    all_ns = [target_ns] + tenant_ns_list
    print(f"\n🏘️  Tenant Isolation Assessment: {len(all_ns)} namespace(s)", file=sys.stderr)
    print(f"   Target: {target_ns}", file=sys.stderr)
    print(f"   Tenants: {', '.join(tenant_ns_list)}", file=sys.stderr)

    sections = []

    checks = [
        ("SA Isolation Matrix", lambda: scan_sa_isolation_matrix(target_ns, tenant_ns_list)),
        ("Webhook Tenant Scope", lambda: scan_webhook_tenant_scope(all_ns)),
        ("Resource Quotas", lambda: scan_resource_quotas(all_ns)),
        ("Node Scheduling", lambda: scan_node_scheduling_isolation(all_ns)),
        ("Data-Plane Isolation", lambda: scan_data_plane_isolation(all_ns)),
        ("Cross-NS References", lambda: scan_cross_namespace_references(all_ns)),
    ]

    for name, check_fn in checks:
        print(f"   [{checks.index((name, check_fn)) + 1}/{len(checks)}] {name}...", file=sys.stderr)
        summary, check_findings, error = check_fn()
        sections.append(summary)
        for sev in findings:
            findings[sev].extend(check_findings.get(sev, []))

    total = sum(len(v) for v in findings.values())
    overall = "--- TENANT ISOLATION ASSESSMENT ---\n"
    overall += f"Namespaces: {', '.join(all_ns)}\n"
    if total:
        overall += f"Found {total} tenant isolation issue(s)\n"
    else:
        overall += "All tenant isolation checks passed\n"
    overall += "\n".join(sections)

    return overall, findings, None


def run_simulated_attacker_tenant(target_ns, tenant_ns=None, image=None, timeout=120, dry_run=False):
    """Deploy a recon pod in a separate namespace to test isolation from a real tenant perspective."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    image = image or DEFAULT_RECON_IMAGE
    created_ns = False
    pod_name = f"tenant-recon-{random.randint(10000, 99999)}"

    if tenant_ns:
        ns_obj = get_single_json("namespace", tenant_ns)
        if not ns_obj:
            return "", findings, f"Tenant namespace '{tenant_ns}' not found"
        attacker_ns = tenant_ns
    else:
        attacker_ns = f"recon-tenant-{random.randint(10000, 99999)}"

    pod_overrides = json.dumps({
        "apiVersion": "v1",
        "spec": {
            "containers": [{
                "name": "recon",
                "image": image,
                "command": ["sleep", str(timeout)],
                "resources": {
                    "limits": {"cpu": "100m", "memory": "128Mi"},
                    "requests": {"cpu": "50m", "memory": "64Mi"},
                },
                "securityContext": {"allowPrivilegeEscalation": False},
            }],
            "restartPolicy": "Never",
            "activeDeadlineSeconds": timeout,
        },
    })

    if dry_run:
        print(f"\n{'=' * 70}")
        print("SIMULATED ATTACKER TENANT — DRY RUN (no resources will be created)")
        print(f"{'=' * 70}\n")
        print(f"Attacker namespace: {attacker_ns} ({'existing' if tenant_ns else 'will be created'})")
        print(f"Target namespace:   {target_ns}")
        print(f"Pod name:           {pod_name}")
        print(f"Image:              {image}")
        print("\nChecks that would run:")
        print(f"  1. API access to {target_ns} secrets")
        print(f"  2. API access to {target_ns} pods")
        print(f"  3. API access to {target_ns} configmaps")
        print(f"  4. Network reach to {target_ns} services")
        print(f"  5. DNS discovery of {target_ns} services")
        print("  6. Cloud metadata service probe")
        print("  7. Egress test")
        print(f"{'=' * 70}")
        return "", findings, None

    target_services = _get_target_services(target_ns)

    print("\n🎭 Simulated Attacker Tenant", file=sys.stderr)
    print(f"   Attacker: {attacker_ns} ({'existing' if tenant_ns else 'creating...'})", file=sys.stderr)
    print(f"   Target:   {target_ns}", file=sys.stderr)

    try:
        if not tenant_ns:
            ns_manifest = {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": attacker_ns, "labels": {"kubectl-recon": "tenant-test"}},
            }
            if not apply_json(ns_manifest):
                return "", findings, (
                    f"Cannot create namespace '{attacker_ns}'. "
                    "Use --tenant-ns to specify an existing namespace."
                )
            created_ns = True
            print(f"   Created namespace '{attacker_ns}'", file=sys.stderr)

        print(f"   Deploying recon pod '{pod_name}'...", file=sys.stderr)
        if not run_pod(pod_name, attacker_ns, image, pod_overrides):
            return "", findings, "Tenant recon pod deployment failed"

        if not wait_for_pod(pod_name, attacker_ns, timeout=60):
            return "", findings, "Tenant recon pod did not become ready"
        print("   Pod is running. Executing checks...\n", file=sys.stderr)

        api_base = "https://kubernetes.default.svc/api/v1"
        sa_token_cmd = "cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null"

        # Check 1: API access to target secrets
        print(f"   [1/7] Testing API access to {target_ns} secrets...", file=sys.stderr)
        rc, out = exec_in_pod(
            pod_name, attacker_ns,
            ["sh", "-c", f"curl -sk -H \"Authorization: Bearer $({sa_token_cmd})\" {api_base}/namespaces/{target_ns}/secrets"],
            timeout=10,
        )
        if rc == 0 and out and '"items"' in out:
            findings["CRITICAL"].append(
                f"🚨 {attacker_ns}: Tenant API access — can read secrets in {target_ns} "
                f"using default SA [K8S-SEC-086]"
            )

        # Check 2: API access to target pods
        print(f"   [2/7] Testing API access to {target_ns} pods...", file=sys.stderr)
        rc, out = exec_in_pod(
            pod_name, attacker_ns,
            ["sh", "-c", f"curl -sk -H \"Authorization: Bearer $({sa_token_cmd})\" {api_base}/namespaces/{target_ns}/pods"],
            timeout=10,
        )
        if rc == 0 and out and '"items"' in out:
            findings["IMPORTANT"].append(
                f"⚠️  {attacker_ns}: Tenant API access — can list pods in {target_ns} "
                f"using default SA [K8S-SEC-086]"
            )

        # Check 3: API access to target configmaps
        print(f"   [3/7] Testing API access to {target_ns} configmaps...", file=sys.stderr)
        rc, out = exec_in_pod(
            pod_name, attacker_ns,
            ["sh", "-c", f"curl -sk -H \"Authorization: Bearer $({sa_token_cmd})\" {api_base}/namespaces/{target_ns}/configmaps"],
            timeout=10,
        )
        if rc == 0 and out and '"items"' in out:
            findings["IMPORTANT"].append(
                f"⚠️  {attacker_ns}: Tenant API access — can list configmaps in {target_ns} "
                f"using default SA [K8S-SEC-086]"
            )

        # Check 4: Network reach to target services
        print(f"   [4/7] Testing network reach to {target_ns} services...", file=sys.stderr)
        for svc in target_services[:10]:
            svc_name = svc["name"]
            port = svc["port"]
            rc, out = exec_in_pod(
                pod_name, attacker_ns,
                ["sh", "-c", f"curl -s -m 2 -o /dev/null -w '%{{http_code}}' http://{svc_name}.{target_ns}.svc.cluster.local:{port}"],
                timeout=5,
            )
            if rc == 0 and out and out != "000":
                findings["IMPORTANT"].append(
                    f"⚠️  {attacker_ns}: Tenant network reach — can reach "
                    f"{target_ns}/{svc_name}:{port} (HTTP {out}) [K8S-SEC-085]"
                )

        # Check 5: DNS discovery
        print(f"   [5/7] Testing DNS discovery of {target_ns}...", file=sys.stderr)
        rc, out = exec_in_pod(
            pod_name, attacker_ns,
            ["sh", "-c", f"nslookup {target_ns}.svc.cluster.local 2>/dev/null || host {target_ns}.svc.cluster.local 2>/dev/null || echo 'no-dns'"],
            timeout=5,
        )
        dns_services = []
        for svc in target_services[:5]:
            rc2, out2 = exec_in_pod(
                pod_name, attacker_ns,
                ["sh", "-c", f"nslookup {svc['name']}.{target_ns}.svc.cluster.local 2>/dev/null | grep -i address | tail -1"],
                timeout=5,
            )
            if rc2 == 0 and out2 and "address" in out2.lower():
                dns_services.append(svc["name"])
        if dns_services:
            findings["MODERATE"].append(
                f"⚠️  {attacker_ns}: Tenant network reach — DNS resolves {len(dns_services)} "
                f"service(s) in {target_ns}: {', '.join(dns_services)} [K8S-SEC-085]"
            )

        # Check 6: Cloud metadata
        print("   [6/7] Probing cloud metadata service...", file=sys.stderr)
        rc, out = exec_in_pod(
            pod_name, attacker_ns,
            ["curl", "-s", "-m", "3", "http://169.254.169.254/latest/meta-data/"],
            timeout=5,
        )
        if rc == 0 and out and "404" not in out:
            findings["CRITICAL"].append(
                f"🚨 {attacker_ns}/{pod_name}: Metadata service accessible at 169.254.169.254 "
                f"— cloud credentials may be shared across tenants [K8S-SEC-085]"
            )

        # Check 7: Egress test
        print("   [7/7] Testing egress connectivity...", file=sys.stderr)
        rc, out = exec_in_pod(
            pod_name, attacker_ns,
            ["curl", "-s", "-m", "5", "https://ifconfig.me"],
            timeout=8,
        )
        if rc == 0 and out:
            findings["INFO"].append(
                f"ℹ️  {attacker_ns}/{pod_name}: Tenant has unrestricted egress — "
                f"external IP: {out.strip()[:45]}"
            )

    except Exception as e:
        print(f"   ❌ Simulated tenant error: {e}", file=sys.stderr)
        return "", findings, f"Simulated tenant error: {str(e)[:100]}"
    finally:
        print("\n   🧹 Cleaning up...", file=sys.stderr)
        if delete_pod(pod_name, attacker_ns):
            print(f"   ✅ Deleted pod '{pod_name}'", file=sys.stderr)
        else:
            print(f"   ⚠️  Could not delete pod '{pod_name}' in '{attacker_ns}'", file=sys.stderr)

        if created_ns:
            if delete_resource("namespace", attacker_ns):
                print(f"   ✅ Deleted namespace '{attacker_ns}'", file=sys.stderr)
            else:
                print(f"   ⚠️  Could not delete namespace '{attacker_ns}' — clean up manually", file=sys.stderr)

    total = sum(len(v) for v in findings.values())
    summary = "--- SIMULATED ATTACKER TENANT ---\n"
    summary += f"Attacker: {attacker_ns} → Target: {target_ns}\n"
    if total:
        summary += f"Found {total} isolation failure(s)\n"
    else:
        summary += "Tenant isolation verified — no cross-tenant access detected\n"
    return summary, findings, None


def _get_target_services(namespace):
    services = get_json("services", namespace=namespace)
    result = []
    for svc in services:
        name = svc.get("metadata", {}).get("name", "")
        if not name:
            continue
        for port_obj in svc.get("spec", {}).get("ports", []):
            port = port_obj.get("port", 80)
            result.append({"name": name, "port": port})
    return result
