"""RBAC scanning for overpermissioned service accounts."""

from kubectl_recon.client import get_json


def scan_rbac(namespace=None, all_namespaces=False):
    """Scan RBAC for overpermissioned service accounts, cluster-admin bindings, and wildcard roles."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}

    target_ns = namespace or "default"

    all_crbs = get_json("clusterrolebindings")
    all_rbs = get_json("rolebindings", namespace=None if all_namespaces else target_ns, all_namespaces=all_namespaces)
    cluster_roles_list = get_json("clusterroles")
    cluster_roles = {r["metadata"]["name"]: r for r in cluster_roles_list}
    service_accounts = get_json(
        "serviceaccounts", namespace=None if all_namespaces else target_ns, all_namespaces=all_namespaces
    )

    if not service_accounts:
        return "", findings, "Could not fetch RBAC data"

    sa_names = set()
    for sa in service_accounts:
        sa_ns = sa.get("metadata", {}).get("namespace", "")
        sa_name = sa.get("metadata", {}).get("name", "")
        if all_namespaces or sa_ns == target_ns:
            sa_names.add((sa_ns, sa_name))

    checked_bindings = 0
    for crb in all_crbs:
        crb_name = crb.get("metadata", {}).get("name", "")
        role_ref = crb.get("roleRef", {})
        role_name = role_ref.get("name", "")

        for subject in crb.get("subjects", []):
            if subject.get("kind") != "ServiceAccount":
                continue
            s_name = subject.get("name", "")
            s_ns = subject.get("namespace", "")
            if (s_ns, s_name) not in sa_names:
                continue

            checked_bindings += 1
            sa_id = f"{s_ns}/{s_name}"

            if role_name == "cluster-admin":
                findings["CRITICAL"].append(
                    f"🚨 {sa_id}: SA bound to cluster-admin via ClusterRoleBinding '{crb_name}' - Full cluster access"
                )
                continue

            cr = cluster_roles.get(role_name, {})
            rules = cr.get("rules", [])

            for rule in rules:
                resources = rule.get("resources", [])
                verbs = rule.get("verbs", [])

                if "*" in resources and "*" in verbs:
                    findings["HIGH"].append(
                        f"⚠️  {sa_id}: Wildcard RBAC role '{role_name}' grants * resources and * verbs via ClusterRoleBinding"
                    )
                    break

            for rule in rules:
                resources = rule.get("resources", [])
                verbs = rule.get("verbs", [])

                if "secrets" in resources and any(v in verbs for v in ["get", "list", "watch"]):
                    findings["HIGH"].append(
                        f"⚠️  {sa_id}: SA has cluster-wide secret read access via role '{role_name}'"
                    )
                    break

            for rule in rules:
                resources = rule.get("resources", [])
                verbs = rule.get("verbs", [])

                if any(r in resources for r in ["pods/exec", "pods/attach"]):
                    findings["HIGH"].append(f"⚠️  {sa_id}: SA has pod exec/attach access via role '{role_name}'")
                    break

            for rule in rules:
                verbs = rule.get("verbs", [])
                if any(v in verbs for v in ["bind", "impersonate", "escalate"]):
                    esc_verbs = [v for v in verbs if v in ("bind", "impersonate", "escalate")]
                    findings["MEDIUM"].append(
                        f"⚠️  {sa_id}: SA has RBAC escalation verbs ({', '.join(esc_verbs)}) via role '{role_name}'"
                    )
                    break

    for rb in all_rbs:
        rb_name = rb.get("metadata", {}).get("name", "")
        rb_ns = rb.get("metadata", {}).get("namespace", "")
        role_ref = rb.get("roleRef", {})
        role_name = role_ref.get("name", "")
        role_kind = role_ref.get("kind", "")

        if role_kind == "ClusterRole" and role_name == "cluster-admin":
            for subject in rb.get("subjects", []):
                s_name = subject.get("name", "")
                s_ns = subject.get("namespace", rb_ns)
                s_kind = subject.get("kind", "")
                if (s_ns, s_name) in sa_names or all_namespaces:
                    findings["CRITICAL"].append(
                        f"🚨 {s_ns}/{s_name}: {s_kind} bound to cluster-admin via RoleBinding '{rb_name}' in {rb_ns}"
                    )

        for subject in rb.get("subjects", []):
            if subject.get("kind") != "ServiceAccount":
                continue
            s_name = subject.get("name", "")
            s_ns = subject.get("namespace", rb_ns)
            if s_name == "default" and (s_ns, s_name) in sa_names:
                if role_name not in ("system:image-puller", "system:deployer", "system:image-builder"):
                    findings["MEDIUM"].append(
                        f"⚠️  {s_ns}/default: Default SA has non-default RoleBinding '{rb_name}' to role '{role_name}'"
                    )

    total = sum(len(v) for v in findings.values())
    summary = f"--- RBAC SCAN ---\nChecked {len(sa_names)} service accounts, {checked_bindings} cluster role bindings\n"
    if total:
        summary += f"Found {total} RBAC issue(s)\n"
    else:
        summary += "No RBAC issues found\n"
    return summary, findings, None


DEFAULT_RECON_IMAGE = "alpine/curl:latest"
