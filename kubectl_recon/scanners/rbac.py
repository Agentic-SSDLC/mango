"""RBAC scanning for overpermissioned service accounts."""

import json
import subprocess
from kubectl_recon.constants import OC


def scan_rbac(namespace=None, all_namespaces=False):
    """Scan RBAC for overpermissioned service accounts, cluster-admin bindings, and wildcard roles."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}

    target_ns = namespace or "default"

    try:
        cmd = [OC, "get", "clusterrolebindings", "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        all_crbs = json.loads(output).get("items", [])
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
        all_crbs = []

    try:
        cmd = [OC, "get", "rolebindings", "-o", "json"]
        if all_namespaces:
            cmd.append("-A")
        else:
            cmd.extend(["-n", target_ns])
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        all_rbs = json.loads(output).get("items", [])
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
        all_rbs = []

    try:
        cmd = [OC, "get", "clusterroles", "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        cluster_roles = {r["metadata"]["name"]: r for r in json.loads(output).get("items", [])}
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
        cluster_roles = {}

    try:
        cmd = [OC, "get", "serviceaccounts", "-o", "json"]
        if all_namespaces:
            cmd.append("-A")
        else:
            cmd.extend(["-n", target_ns])
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        service_accounts = json.loads(output).get("items", [])
    except Exception as e:
        return "", findings, f"Could not fetch RBAC data: {e}"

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
                api_groups = rule.get("apiGroups", [""])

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
                    findings["HIGH"].append(
                        f"⚠️  {sa_id}: SA has pod exec/attach access via role '{role_name}'"
                    )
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


