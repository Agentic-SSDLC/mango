"""Multi-operator scanning -- cluster-wide operator census and cross-operator attack chains."""

import sys

from kubectl_recon.client import auth_can_i, get_json
from kubectl_recon.scanners.operator import (
    assess_blast_radius,
    discover_operand_namespaces,
    discover_operator,
    discover_operator_crds,
    map_operator_rbac,
)


def discover_all_operators(namespace=None):
    """Find all operator deployments in the cluster.

    Returns list of dicts: {name, namespace, sa, image}
    """
    if namespace:
        deployments = get_json("deployments", namespace=namespace)
    else:
        deployments = get_json("deployments", all_namespaces=True)

    operators = []
    for dep in deployments:
        name = dep.get("metadata", {}).get("name", "")
        if "operator" not in name.lower():
            continue
        ns = dep.get("metadata", {}).get("namespace", "")
        pod_spec = dep.get("spec", {}).get("template", {}).get("spec", {})
        sa = pod_spec.get("serviceAccountName", "default")
        image = pod_spec.get("containers", [{}])[0].get("image", "unknown") if pod_spec.get("containers") else "unknown"
        operators.append({"name": name, "namespace": ns, "sa": sa, "image": image})

    return operators


def scan_all_operators(namespace=None):
    """Scan all operators in the cluster and map their combined attack surface.

    Returns (summary, operator_profiles, cross_operator_findings)
    """
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    print("🔍 Discovering all operators in the cluster...", file=sys.stderr)
    operators = discover_all_operators(namespace=namespace)
    print(f"   Found {len(operators)} operator deployment(s)", file=sys.stderr)

    profiles = []
    all_namespace_map = {}

    for op in operators:
        print(f"   Profiling: {op['namespace']}/{op['name']}...", file=sys.stderr)
        try:
            info = discover_operator(op["name"])
            rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
            crds = discover_operator_crds(op["name"], info["namespace"], None)
            operand_ns = discover_operand_namespaces(crds, info["namespace"])
            blast = assess_blast_radius(rbac, crds, {}, operand_ns)

            profile = {
                "name": op["name"],
                "namespace": info["namespace"],
                "sa": info["service_accounts"],
                "image": op["image"],
                "blast_radius": blast,
                "crds": crds,
                "dangerous_permissions": rbac.get("dangerous_permissions", []),
                "namespace_access": rbac.get("namespace_access", {}),
                "operand_namespaces": operand_ns,
                "all_namespaces": sorted({info["namespace"]} | set(operand_ns)),
            }
            profiles.append(profile)

            for ns_name in profile["all_namespaces"]:
                if ns_name not in all_namespace_map:
                    all_namespace_map[ns_name] = []
                all_namespace_map[ns_name].append(op["name"])
        except (SystemExit, Exception) as e:
            if isinstance(e, SystemExit):
                continue
            print(f"   ⚠️  Could not profile {op['name']}: {e}", file=sys.stderr)

    # Cross-operator analysis
    print("   Analyzing cross-operator interactions...", file=sys.stderr)
    cross_findings = _find_cross_operator_risks(profiles, all_namespace_map, findings)

    # Summary
    total = sum(len(v) for v in findings.values())
    summary = "--- MULTI-OPERATOR SCAN ---\n"
    summary += f"Operators profiled: {len(profiles)}\n"
    summary += f"Shared namespaces: {sum(1 for ns, ops in all_namespace_map.items() if len(ops) > 1)}\n"
    if total:
        summary += f"Cross-operator findings: {total}\n"
    else:
        summary += "No cross-operator risks found\n"

    return summary, profiles, findings


def _find_cross_operator_risks(profiles, namespace_map, findings):
    """Identify cross-operator attack paths."""

    # 1. Shared namespaces (privilege confusion)
    for ns_name, op_names in namespace_map.items():
        if len(op_names) > 1 and ns_name != "[cluster-wide]":
            findings["MODERATE"].append(
                f"⚠️  Namespace '{ns_name}': Shared by operators {', '.join(op_names)} "
                f"-- Privilege confusion risk: one operator's SA may access another's resources"
            )

    # 2. Cross-operator CRD manipulation
    for op_a in profiles:
        for op_b in profiles:
            if op_a["name"] == op_b["name"]:
                continue

            for sa in op_a["sa"]:
                for crd in op_b["crds"]:
                    crd_name = crd.get("name", "")
                    plural = crd_name.split(".")[0] if "." in crd_name else crd_name
                    group = ".".join(crd_name.split(".")[1:]) if "." in crd_name else ""
                    resource = f"{plural}.{group}" if group else plural

                    can_create = auth_can_i("create", resource, sa_namespace=op_a["namespace"], sa_name=sa)
                    if can_create:
                        findings["CRITICAL"].append(
                            f"🚨 Cross-operator: {op_a['name']} SA '{sa}' can CREATE "
                            f"{crd.get('kind', crd_name)} CRs owned by {op_b['name']} "
                            f"-- Compromising {op_a['name']} enables manipulation of {op_b['name']}"
                        )

                    can_update = auth_can_i("update", resource, sa_namespace=op_a["namespace"], sa_name=sa)
                    if can_update:
                        findings["IMPORTANT"].append(
                            f"⚠️  Cross-operator: {op_a['name']} SA '{sa}' can UPDATE "
                            f"{crd.get('kind', crd_name)} CRs owned by {op_b['name']}"
                        )

    # 3. Operators with cluster-admin (affects all other operators)
    cluster_admins = [op for op in profiles if op["blast_radius"] == "CRITICAL"]
    if len(cluster_admins) > 1:
        names = [op["name"] for op in cluster_admins]
        findings["IMPORTANT"].append(
            f"⚠️  Multiple operators with CRITICAL blast radius: {', '.join(names)} "
            f"-- Compromising any one gives cluster-admin access to all others"
        )

    # 4. Operators whose SAs can exec into other operators' pods
    for op_a in profiles:
        for op_b in profiles:
            if op_a["name"] == op_b["name"]:
                continue
            for sa in op_a["sa"]:
                can_exec = auth_can_i("create", "pods/exec", sa_namespace=op_b["namespace"], sa_name=sa)
                if can_exec:
                    findings["CRITICAL"].append(
                        f"🚨 Cross-operator: {op_a['name']} SA '{sa}' can EXEC into pods "
                        f"in {op_b['name']}'s namespace '{op_b['namespace']}' "
                        f"-- Direct path to {op_b['name']}'s SA token"
                    )

    # 5. Overlapping webhook configurations
    all_webhooks = get_json("validatingwebhookconfigurations", all_namespaces=True)
    all_webhooks.extend(get_json("mutatingwebhookconfigurations", all_namespaces=True))
    resource_to_webhooks = {}
    for wh in all_webhooks:
        wh_name = wh.get("metadata", {}).get("name", "")
        for rule in wh.get("webhooks", []):
            for r in rule.get("rules", []):
                for res in r.get("resources", []):
                    for api_group in r.get("apiGroups", [""]):
                        key = f"{api_group}/{res}" if api_group else res
                        resource_to_webhooks.setdefault(key, []).append(wh_name)
    for resource_key, wh_names in resource_to_webhooks.items():
        if len(set(wh_names)) > 1:
            findings["MODERATE"].append(
                f"⚠️  Overlapping webhooks on '{resource_key}': {', '.join(set(wh_names))} "
                f"-- Conflicting validation/mutation may create bypass opportunities"
            )

    return findings


def format_multi_operator_report(profiles, findings):
    """Format multi-operator scan as markdown."""
    lines = []
    lines.append("## Multi-Operator Attack Surface\n")
    lines.append(f"**{len(profiles)} operators profiled**\n")

    lines.append("### Operator Census\n")
    lines.append("| Operator | Namespace | SA | Blast Radius | CRDs | Namespaces |")
    lines.append("|----------|-----------|-----|-------------|------|-----------|")
    for op in sorted(profiles, key=lambda x: x["blast_radius"], reverse=True):
        crds = len(op["crds"])
        ns_count = len(op["all_namespaces"])
        lines.append(
            f"| {op['name']} | {op['namespace']} | {', '.join(op['sa'])} "
            f"| **{op['blast_radius']}** | {crds} | {ns_count} |"
        )
    lines.append("")

    critical_findings = findings.get("CRITICAL", [])
    high_findings = findings.get("IMPORTANT", [])
    if critical_findings or high_findings:
        lines.append("### Cross-Operator Attack Chains\n")
        for f in critical_findings:
            lines.append(f"- {f}")
        for f in high_findings:
            lines.append(f"- {f}")
        lines.append("")

    return "\n".join(lines)
