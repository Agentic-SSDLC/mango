"""Operator-aware scanning — discovery, RBAC mapping, blast radius."""

import sys

from mango.client import get_json, get_single_json, get_text

PURPOSE_KEYWORDS = {
    "database": [
        "postgres",
        "mysql",
        "mongo",
        "mariadb",
        "cockroach",
        "couchdb",
        "redis",
        "cassandra",
        "sql",
        "database",
        "db",
    ],
    "messaging": ["kafka", "rabbitmq", "amqp", "pulsar", "nats", "activemq", "queue", "messaging"],
    "certificate": ["cert-manager", "certificate", "tls", "acme", "x509", "issuer", "letsencrypt"],
    "monitoring": ["prometheus", "grafana", "monitoring", "alertmanager", "thanos", "metrics", "observability"],
    "logging": ["elastic", "elasticsearch", "fluentd", "fluentbit", "loki", "kibana", "logging", "logstash"],
    "storage": ["ceph", "rook", "minio", "storage", "nfs", "gluster", "longhorn", "backup"],
    "networking": ["istio", "envoy", "ingress", "nginx", "haproxy", "traefik", "calico", "cilium", "service-mesh"],
    "security": ["vault", "keycloak", "oauth", "opa", "gatekeeper", "falco", "kyverno", "policy"],
    "ci_cd": ["argo", "tekton", "flux", "jenkins", "pipeline", "gitops"],
    "virtualization": ["kubevirt", "vm", "virtual-machine", "hyperconverged"],
}

DATA_SENSITIVITY_MAP = {
    "database": ("IMPORTANT", "Compromise gives access to application databases and stored credentials"),
    "messaging": ("IMPORTANT", "Compromise enables message interception and injection across services"),
    "certificate": ("CRITICAL", "Compromise enables MitM on all TLS-protected internal traffic"),
    "monitoring": ("MODERATE", "Compromise enables reconnaissance of all workloads and infrastructure metrics"),
    "logging": ("MODERATE", "Compromise exposes application logs potentially containing sensitive data"),
    "storage": ("IMPORTANT", "Compromise gives access to persistent data across applications"),
    "networking": ("IMPORTANT", "Compromise enables traffic interception and routing manipulation"),
    "security": ("CRITICAL", "Compromise undermines authentication/authorization for the entire cluster"),
    "ci_cd": ("IMPORTANT", "Compromise enables supply chain attacks through pipeline manipulation"),
    "virtualization": ("IMPORTANT", "Compromise gives access to virtual machine workloads and their data"),
}


def map_data_flows(operator_info):
    """Trace what secrets and ConfigMaps the operator consumes, and what it connects to.

    Returns dict with secret_mounts, configmap_mounts, env_secret_refs, and external_endpoints.
    """
    flows = {
        "secret_mounts": [],
        "configmap_mounts": [],
        "env_secret_refs": [],
        "external_endpoints": [],
    }

    all_ns = operator_info.get("all_namespaces", [operator_info.get("namespace", "")])
    for ns in all_ns:
        pods = get_json("pods", namespace=ns)
        for pod in pods:
            pod_name = pod.get("metadata", {}).get("name", "")
            spec = pod.get("spec", {})
            volumes = {v.get("name", ""): v for v in spec.get("volumes", [])}

            for container in spec.get("containers", []):
                for vm in container.get("volumeMounts", []):
                    vol = volumes.get(vm.get("name", ""))
                    if not vol:
                        continue
                    if vol.get("secret"):
                        flows["secret_mounts"].append(
                            {
                                "pod": f"{ns}/{pod_name}",
                                "secret": vol["secret"].get("secretName", ""),
                                "mount_path": vm.get("mountPath", ""),
                            }
                        )
                    if vol.get("configMap"):
                        flows["configmap_mounts"].append(
                            {
                                "pod": f"{ns}/{pod_name}",
                                "configmap": vol["configMap"].get("name", ""),
                                "mount_path": vm.get("mountPath", ""),
                            }
                        )

                for env in container.get("env", []):
                    ref = env.get("valueFrom", {}).get("secretKeyRef", {})
                    if ref.get("name"):
                        flows["env_secret_refs"].append(
                            {
                                "pod": f"{ns}/{pod_name}",
                                "secret": ref["name"],
                                "key": ref.get("key", ""),
                                "env_var": env.get("name", ""),
                            }
                        )

    return flows


def build_operator_profile(operator_info, csv_data=None, crd_field_descriptions=None):
    """Build a profile describing what an operator does and its business impact.

    Pure function — no cluster calls. Infers purpose from CSV metadata,
    CRD field descriptions, env vars, and container image name.
    """
    profile = {
        "display_name": "",
        "description": "",
        "keywords": [],
        "provider": "",
        "maturity": "",
        "links": [],
        "inferred_purpose": "",
        "inferred_category": "",
        "manages": [],
        "data_sensitivity": "",
        "business_impact": "",
    }

    if csv_data:
        spec = csv_data.get("spec", {})
        profile["display_name"] = spec.get("displayName", "")
        profile["description"] = spec.get("description", "")
        profile["keywords"] = spec.get("keywords", [])
        profile["provider"] = spec.get("provider", {}).get("name", "")
        profile["maturity"] = spec.get("maturity", "")
        profile["links"] = spec.get("links", [])

    signal_words = []
    image = operator_info.get("image", "").lower()
    signal_words.append(image)
    signal_words.append(operator_info.get("operator_name", "").lower())
    signal_words.extend(kw.lower() for kw in profile["keywords"])
    signal_words.append(profile["description"].lower())
    for env_name in operator_info.get("all_env_vars", {}):
        signal_words.append(env_name.lower())
    for label_val in operator_info.get("labels", {}).values():
        signal_words.append(str(label_val).lower())
    for label_val in operator_info.get("pod_labels", {}).values():
        signal_words.append(str(label_val).lower())
    for ann_key in operator_info.get("annotations", {}):
        signal_words.append(ann_key.lower())
    if crd_field_descriptions:
        for fd in crd_field_descriptions:
            signal_words.append(fd.get("description", "").lower())
            signal_words.append(fd.get("field", "").lower())

    signal_text = " ".join(signal_words)

    best_category = ""
    best_score = 0
    for category, keywords in PURPOSE_KEYWORDS.items():
        score = sum(1 for kw in keywords if kw in signal_text)
        if score > best_score:
            best_score = score
            best_category = category

    if best_category:
        profile["inferred_category"] = best_category
        profile["inferred_purpose"] = best_category.replace("_", "/").title()
        sensitivity, impact = DATA_SENSITIVITY_MAP.get(best_category, ("MODERATE", ""))
        profile["data_sensitivity"] = sensitivity
        profile["business_impact"] = impact
    else:
        profile["inferred_purpose"] = "General workload management"
        profile["data_sensitivity"] = "MODERATE"
        profile["business_impact"] = "Compromise gives attacker control over operator-managed workloads"

    if crd_field_descriptions:
        profile["manages"] = [fd["description"] for fd in crd_field_descriptions if fd.get("description")][:10]

    profile["data_flows"] = map_data_flows(operator_info)

    has_cluster_admin = any(
        "cluster-admin" in str(p).lower() or p.get("resources") == "*"
        for p in operator_info.get("rbac", {}).get("dangerous_permissions", [])
    )
    if has_cluster_admin and profile["business_impact"]:
        profile["business_impact"] += " (operator has cluster-admin privileges)"

    return profile


def get_csv_data(operator_name, namespace=None):
    """Fetch OLM ClusterServiceVersion and Subscription for an operator. Returns None on vanilla K8s."""
    csv_data = None
    csvs = get_json("csv", all_namespaces=True)
    for csv in csvs:
        csv_name = csv.get("metadata", {}).get("name", "")
        deployments = csv.get("spec", {}).get("install", {}).get("spec", {}).get("deployments", [])
        dep_names = [d.get("name", "") for d in deployments]
        if operator_name in csv_name or operator_name in dep_names:
            csv_data = csv
            break

    if csv_data:
        ns = csv_data.get("metadata", {}).get("namespace", "")
        subs = get_json("subscription", namespace=ns)
        for sub in subs:
            if operator_name in sub.get("spec", {}).get("name", ""):
                csv_data["_subscription"] = sub
                break

    return csv_data


def discover_operator(operator_name):
    """Find an operator's Deployment and ServiceAccount(s)."""
    deployments = get_json("deployments", all_namespaces=True)
    if not deployments:
        raise RuntimeError("Cannot list deployments — check cluster access and permissions")

    match = None
    for dep in deployments:
        name = dep.get("metadata", {}).get("name", "")
        labels = dep.get("metadata", {}).get("labels", {})
        if name == operator_name:
            match = dep
            break
        if labels.get("app.kubernetes.io/name") == operator_name:
            match = dep
            break

    if not match:
        for dep in deployments:
            name = dep.get("metadata", {}).get("name", "")
            if operator_name in name:
                match = dep
                break

    if not match:
        available = []
        for dep in deployments:
            name = dep.get("metadata", {}).get("name", "")
            if "operator" in name.lower():
                ns = dep.get("metadata", {}).get("namespace", "")
                available.append(f"{ns}/{name}")
        avail_str = ", ".join(available[:10]) if available else "none found"
        raise RuntimeError(
            f"Could not find operator deployment '{operator_name}'. "
            f"Available operators: {avail_str}"
        )

    pod_spec = match.get("spec", {}).get("template", {}).get("spec", {})
    sa = pod_spec.get("serviceAccountName", "default")
    ns = match.get("metadata", {}).get("namespace", "")
    dep_name = match.get("metadata", {}).get("name", "")

    env_vars = {}
    all_env_vars = {}
    for container in pod_spec.get("containers", []):
        for env in container.get("env", []):
            name = env.get("name", "")
            value = env.get("value", "")
            all_env_vars[name] = value
            if name in ("WATCH_NAMESPACE", "NAMESPACE", "OPERATOR_NAMESPACE"):
                env_vars[name] = value

    dep_labels = match.get("metadata", {}).get("labels", {})
    dep_annotations = match.get("metadata", {}).get("annotations", {})
    pod_template_labels = match.get("spec", {}).get("template", {}).get("metadata", {}).get("labels", {})
    pod_template_annotations = match.get("spec", {}).get("template", {}).get("metadata", {}).get("annotations", {})

    replicas = match.get("spec", {}).get("replicas", 1)
    containers = pod_spec.get("containers", [])
    has_resource_limits = all(c.get("resources", {}).get("limits") for c in containers)
    has_liveness = any(c.get("livenessProbe") for c in containers)
    has_readiness = any(c.get("readinessProbe") for c in containers)

    has_pdb = False
    pdbs = get_json("poddisruptionbudgets", namespace=ns)
    for pdb in pdbs:
        selector = pdb.get("spec", {}).get("selector", {}).get("matchLabels", {})
        dep_labels = match.get("spec", {}).get("selector", {}).get("matchLabels", {})
        if selector and dep_labels and all(selector.get(k) == v for k, v in dep_labels.items() if k in selector):
            has_pdb = True
            break

    return {
        "operator_name": operator_name,
        "deployment": dep_name,
        "namespace": ns,
        "service_accounts": [sa],
        "env_vars": env_vars,
        "all_env_vars": all_env_vars,
        "image": pod_spec.get("containers", [{}])[0].get("image", "unknown"),
        "labels": dep_labels,
        "annotations": dep_annotations,
        "pod_labels": pod_template_labels,
        "pod_annotations": pod_template_annotations,
        "availability": {
            "replicas": replicas,
            "has_pdb": has_pdb,
            "has_resource_limits": has_resource_limits,
            "has_liveness_probe": has_liveness,
            "has_readiness_probe": has_readiness,
        },
    }


def map_operator_rbac(service_accounts, operator_namespace):
    """Trace the full RBAC graph for the operator's service accounts."""
    all_crbs = get_json("clusterrolebindings")
    all_rbs = get_json("rolebindings", all_namespaces=True)
    all_cluster_roles_list = get_json("clusterroles")
    all_cluster_roles = {r["metadata"]["name"]: r for r in all_cluster_roles_list}

    cluster_role_bindings = []
    role_bindings = []
    namespace_access = {}
    dangerous_permissions = []

    dangerous_resources = {"secrets", "clusterroles", "clusterrolebindings", "roles", "rolebindings"}
    dangerous_subresources = {"pods/exec", "pods/attach"}

    for crb in all_crbs:
        for subject in crb.get("subjects", []):
            if (
                subject.get("kind") == "ServiceAccount"
                and subject.get("name") in service_accounts
                and subject.get("namespace", "") == operator_namespace
            ):
                cr_name = crb.get("roleRef", {}).get("name", "")
                cr = all_cluster_roles.get(cr_name, {})
                rules = cr.get("rules", [])
                cluster_role_bindings.append(
                    {
                        "name": crb["metadata"]["name"],
                        "cluster_role": cr_name,
                        "rule_count": len(rules),
                    }
                )
                namespace_access["[cluster-wide]"] = namespace_access.get("[cluster-wide]", [])
                for rule in rules:
                    resources = rule.get("resources", [])
                    verbs = rule.get("verbs", [])
                    for res in resources:
                        if res == "*" or "*" in verbs:
                            dangerous_permissions.append(
                                {
                                    "resource": res,
                                    "verbs": verbs,
                                    "scope": "cluster-wide",
                                    "severity": "CRITICAL",
                                    "reason": "Wildcard access",
                                }
                            )
                        elif res.lower() in dangerous_resources and any(
                            v in verbs for v in ["create", "update", "patch", "delete"]
                        ):
                            dangerous_permissions.append(
                                {
                                    "resource": res,
                                    "verbs": verbs,
                                    "scope": "cluster-wide",
                                    "severity": "IMPORTANT",
                                    "reason": "RBAC manipulation",
                                }
                            )
                        elif res.lower() == "secrets" and any(v in verbs for v in ["get", "list", "watch"]):
                            dangerous_permissions.append(
                                {
                                    "resource": res,
                                    "verbs": verbs,
                                    "scope": "cluster-wide",
                                    "severity": "IMPORTANT",
                                    "reason": "Cluster-wide secret read access",
                                }
                            )
                        elif res.lower() in dangerous_subresources:
                            dangerous_permissions.append(
                                {
                                    "resource": res,
                                    "verbs": verbs,
                                    "scope": "cluster-wide",
                                    "severity": "IMPORTANT",
                                    "reason": "Pod exec/attach access",
                                }
                            )
                break

    for rb in all_rbs:
        for subject in rb.get("subjects", []):
            if (
                subject.get("kind") == "ServiceAccount"
                and subject.get("name") in service_accounts
                and subject.get("namespace", "") == operator_namespace
            ):
                rb_ns = rb.get("metadata", {}).get("namespace", "")
                role_name = rb.get("roleRef", {}).get("name", "")
                role_bindings.append(
                    {
                        "name": rb["metadata"]["name"],
                        "namespace": rb_ns,
                        "role": role_name,
                    }
                )
                if rb_ns not in namespace_access:
                    namespace_access[rb_ns] = []
                namespace_access[rb_ns].append(f"via RoleBinding {rb['metadata']['name']}")
                break

    if operator_namespace not in namespace_access:
        namespace_access[operator_namespace] = ["operator home namespace"]

    return {
        "cluster_role_bindings": cluster_role_bindings,
        "role_bindings": role_bindings,
        "namespace_access": namespace_access,
        "dangerous_permissions": dangerous_permissions,
    }


def discover_operator_crds(operator_name, operator_namespace, csv_data=None):
    """Find CRDs the operator owns."""
    if csv_data:
        owned = csv_data.get("spec", {}).get("customresourcedefinitions", {}).get("owned", [])
        if owned:
            return [{"name": c.get("name", ""), "kind": c.get("kind", ""), "scope": "Namespaced"} for c in owned]

    crds = get_json("crds")

    owned = []
    for crd in crds:
        labels = crd.get("metadata", {}).get("labels", {})
        name = crd.get("metadata", {}).get("name", "")
        scope = crd.get("spec", {}).get("scope", "Namespaced")
        label_key = f"operators.coreos.com/{operator_name}.{operator_namespace}"
        if label_key in labels:
            kind = crd.get("spec", {}).get("names", {}).get("kind", "")
            owned.append({"name": name, "kind": kind, "scope": scope})

    return owned


def discover_operator_webhooks(operator_name, operator_namespace, csv_data=None):
    """Find webhooks the operator registers."""
    if csv_data:
        wh_defs = csv_data.get("spec", {}).get("webhookdefinitions", [])
        if wh_defs:
            return {
                "validating": [w for w in wh_defs if w.get("type") == "ValidatingAdmissionWebhook"],
                "mutating": [w for w in wh_defs if w.get("type") == "MutatingAdmissionWebhook"],
            }

    validating = []
    mutating = []
    items = get_json("validatingwebhookconfigurations,mutatingwebhookconfigurations")
    for item in items:
        kind = item.get("kind", "")
        for wh in item.get("webhooks", []):
            svc = wh.get("clientConfig", {}).get("service", {})
            if svc.get("namespace", "") == operator_namespace:
                entry = {"name": wh.get("name", ""), "service": f"{svc.get('namespace')}/{svc.get('name')}"}
                if "Validating" in kind:
                    validating.append(entry)
                else:
                    mutating.append(entry)

    return {"validating": validating, "mutating": mutating}


def discover_operand_namespaces(crds_owned, operator_namespace):
    """Find namespaces containing CRs managed by the operator."""
    namespaces = {operator_namespace}
    for crd in crds_owned[:20]:
        output = get_text(
            ["get", crd["name"], "-A", "--no-headers", "-o", "custom-columns=NS:.metadata.namespace"], timeout=10
        )
        for line in output.splitlines():
            ns = line.strip()
            if ns and ns != "<none>":
                namespaces.add(ns)
    return sorted(namespaces)


def detect_rbac_drift(csv_data, actual_rbac):
    """Compare CSV-declared permissions against actual RBAC."""
    if not csv_data:
        return []

    install_spec = csv_data.get("spec", {}).get("install", {}).get("spec", {})
    declared_perms = set()
    for perm_block in install_spec.get("clusterPermissions", []) + install_spec.get("permissions", []):
        for rule in perm_block.get("rules", []):
            for group in rule.get("apiGroups", [""]):
                for resource in rule.get("resources", []):
                    for verb in rule.get("verbs", []):
                        declared_perms.add((group, resource, verb))

    actual_perms = set()
    for crb in actual_rbac.get("cluster_role_bindings", []):
        cr_name = crb.get("cluster_role", "")
        cr = get_single_json("clusterrole", cr_name)
        if not cr:
            continue
        for rule in cr.get("rules", []):
            for group in rule.get("apiGroups", [""]):
                for resource in rule.get("resources", []):
                    for verb in rule.get("verbs", []):
                        actual_perms.add((group, resource, verb))

    undeclared = actual_perms - declared_perms
    drift = []
    for group, resource, verb in sorted(undeclared):
        drift.append({"api_group": group, "resource": resource, "verb": verb, "status": "UNDECLARED"})

    return drift


def assess_blast_radius(rbac, crds, webhooks, operand_namespaces):
    """Rate the operator's blast radius."""
    dangerous = rbac.get("dangerous_permissions", [])
    has_critical = any(d["severity"] == "CRITICAL" for d in dangerous)
    has_high = any(d["severity"] == "IMPORTANT" for d in dangerous)
    cluster_scoped_crds = [c for c in crds if c.get("scope") == "Cluster"]
    has_webhooks = len(webhooks.get("validating", []) + webhooks.get("mutating", [])) > 0
    ns_count = len(operand_namespaces)

    if has_critical or (has_high and cluster_scoped_crds) or (has_high and has_webhooks):
        return "CRITICAL"
    elif has_high or ns_count > 3 or cluster_scoped_crds:
        return "IMPORTANT"
    elif ns_count > 1:
        return "MODERATE"
    return "LOW"


def generate_operator_findings(operator_info):
    """Convert operator analysis into the standard findings dict format."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    ns = operator_info.get("namespace", "unknown")
    dep = operator_info.get("deployment", "unknown")
    op_id = f"{ns}/{dep}"

    for perm in operator_info.get("rbac", {}).get("dangerous_permissions", []):
        res = perm["resource"]
        verbs = ", ".join(perm["verbs"])
        scope = perm["scope"]
        reason = perm["reason"]

        if "secret" in res.lower():
            findings["CRITICAL"].append(f"🚨 {op_id}: Operator SA can read secrets {scope} - {reason}")
        elif res.lower() in ("clusterrolebindings", "clusterroles") and any(
            v in perm["verbs"] for v in ["create", "patch", "update"]
        ):
            findings["IMPORTANT"].append(f"⚠️  {op_id}: Operator SA can modify ClusterRoleBindings - RBAC manipulation risk")
        elif perm["severity"] == "CRITICAL":
            findings["CRITICAL"].append(f"🚨 {op_id}: Operator SA has {reason} on {res} ({verbs}) {scope}")
        elif perm["severity"] == "IMPORTANT":
            findings["IMPORTANT"].append(f"⚠️  {op_id}: Operator SA has {reason} on {res} ({verbs}) {scope}")

    for crd in operator_info.get("crds_owned", []):
        if crd.get("scope") == "Cluster":
            findings["MODERATE"].append(f"⚠️  {op_id}: Manages cluster-scoped CRD '{crd['name']}' - Cluster-wide impact")

    for drift in operator_info.get("rbac_drift", [])[:10]:
        findings["IMPORTANT"].append(
            f"⚠️  {op_id}: RBAC drift - Undeclared permission: {drift['verb']} {drift['resource']} (not in CSV)"
        )

    sub = operator_info.get("supply_chain", {})
    if sub.get("install_plan_approval") == "Automatic":
        findings["MODERATE"].append(f"⚠️  {op_id}: OLM InstallPlan approval is Automatic - Untrusted upgrades auto-deploy")

    avail = operator_info.get("availability", {})
    if avail:
        if avail.get("replicas", 1) <= 1:
            findings["MODERATE"].append(
                f"⚠️  {op_id}: Operator has {avail.get('replicas', 1)} replica - Single point of failure (DoS risk)"
            )
        if not avail.get("has_pdb"):
            findings["LOW"].append(
                f"ℹ️  {op_id}: No PodDisruptionBudget - Operator can be evicted during node maintenance"
            )
        if not avail.get("has_resource_limits"):
            findings["MODERATE"].append(f"⚠️  {op_id}: Operator pod has no resource limits - Resource starvation DoS risk")
        if not avail.get("has_liveness_probe"):
            findings["LOW"].append(
                f"ℹ️  {op_id}: Operator has no liveness probe - Cluster cannot detect and restart unhealthy operator"
            )
        if not avail.get("has_readiness_probe"):
            findings["LOW"].append(f"ℹ️  {op_id}: Operator has no readiness probe - May receive traffic before ready")

    # Operator exploitation analysis (CR escalation, exposed SA tracing, config injection)
    from mango.scanners.operator_exploit import run_operator_exploit_analysis

    print("🔬 Running operator exploitation analysis...", file=sys.stderr)
    exploit_findings = run_operator_exploit_analysis(operator_info)
    for sev in findings:
        findings[sev].extend(exploit_findings.get(sev, []))

    return findings


def format_operator_report(operator_info, full_output=False, markdown=False):
    """Format operator access map as a human-readable report."""
    if markdown:
        return _format_operator_report_markdown(operator_info, full_output)
    return _format_operator_report_ascii(operator_info, full_output)


def _format_operator_report_markdown(operator_info, full_output=False):
    """Format operator access map as proper markdown."""
    lines = []
    lines.append("## Operator Access Map\n")

    blast = operator_info.get("blast_radius", "UNKNOWN")
    lines.append("| Property | Value |")
    lines.append("|----------|-------|")
    lines.append(f"| Operator | {operator_info.get('operator_name', 'unknown')} |")
    lines.append(f"| Deployment | {operator_info.get('deployment', 'unknown')} |")
    lines.append(f"| Namespace | {operator_info.get('namespace', 'unknown')} |")
    lines.append(f"| ServiceAccount | {', '.join(operator_info.get('service_accounts', []))} |")
    lines.append(f"| Image | `{operator_info.get('image', 'unknown')}` |")
    op_version = operator_info.get("operator_version")
    if op_version:
        lines.append(f"| Version | {op_version} |")
    csv_name = operator_info.get("csv_name")
    if csv_name:
        lines.append(f"| CSV | {csv_name} |")
    lines.append(f"| Blast Radius | **{blast}** |")
    lines.append("")

    profile = operator_info.get("operator_profile", {})
    if profile and (profile.get("display_name") or profile.get("inferred_purpose")):
        lines.append("### Operator Profile\n")
        lines.append("| Property | Value |")
        lines.append("|----------|-------|")
        if profile.get("display_name"):
            lines.append(f"| Display Name | {profile['display_name']} |")
        if profile.get("provider"):
            lines.append(f"| Provider | {profile['provider']} |")
        if profile.get("maturity"):
            lines.append(f"| Maturity | {profile['maturity']} |")
        lines.append(f"| Purpose | {profile.get('inferred_purpose', 'Unknown')} |")
        if profile.get("data_sensitivity"):
            lines.append(f"| Data Sensitivity | **{profile['data_sensitivity']}** |")
        lines.append("")
        if profile.get("business_impact"):
            lines.append(f"**Business Impact:** {profile['business_impact']}\n")
        if profile.get("description"):
            lines.append(f"**Description:** {profile['description']}\n")
        if profile.get("keywords"):
            lines.append(f"**Keywords:** {', '.join(profile['keywords'])}\n")
        if profile.get("links"):
            lines.append("**Documentation:**\n")
            for link in profile["links"]:
                lines.append(f"- [{link.get('name', 'Link')}]({link.get('url', '')})")
            lines.append("")

    ns_access = operator_info.get("rbac", {}).get("namespace_access", {})
    if ns_access:
        lines.append("### Namespace Access Map\n")
        lines.append("| Namespace | Access |")
        lines.append("|-----------|--------|")
        for ns_name, access_list in sorted(ns_access.items()):
            detail = ", ".join(access_list) if isinstance(access_list, list) else str(access_list)
            lines.append(f"| {ns_name} | {detail} |")
        lines.append("")

    crds = operator_info.get("crds_owned", [])
    if crds:
        cluster_crds = [c for c in crds if c.get("scope") == "Cluster"]
        lines.append(f"### CRDs Owned ({len(crds)} total, {len(cluster_crds)} cluster-scoped)\n")
        lines.append("| CRD | Kind | Scope |")
        lines.append("|-----|------|-------|")
        for crd in crds:
            scope = "Cluster" if crd.get("scope") == "Cluster" else "Namespaced"
            lines.append(f"| {crd['name']} | {crd.get('kind', '?')} | {scope} |")
        lines.append("")

    webhooks = operator_info.get("webhooks", {})
    wh_count = len(webhooks.get("validating", [])) + len(webhooks.get("mutating", []))
    lines.append(f"### Webhooks ({wh_count})\n")
    if wh_count == 0:
        lines.append("None registered.\n")
    else:
        lines.append("| Type | Name | Service |")
        lines.append("|------|------|---------|")
        for wh in webhooks.get("validating", []):
            lines.append(f"| Validating | {wh.get('name', '?')} | {wh.get('service', '?')} |")
        for wh in webhooks.get("mutating", []):
            lines.append(f"| Mutating | {wh.get('name', '?')} | {wh.get('service', '?')} |")
        lines.append("")

    dangerous = operator_info.get("rbac", {}).get("dangerous_permissions", [])
    if dangerous:
        lines.append(f"### Dangerous Permissions ({len(dangerous)})\n")
        lines.append("| Severity | Resource | Verbs | Scope | Reason |")
        lines.append("|----------|----------|-------|-------|--------|")
        shown = set()
        for perm in dangerous:
            key = f"{perm['resource']}-{perm['scope']}"
            if key not in shown:
                shown.add(key)
                verbs = ", ".join(perm["verbs"])
                lines.append(
                    f"| {perm['severity']} | {perm['resource']} | {verbs} | {perm['scope']} | {perm['reason']} |"
                )
        lines.append("")

    drift = operator_info.get("rbac_drift", [])
    if drift:
        limit = len(drift) if full_output else min(10, len(drift))
        lines.append(f"### RBAC Drift ({len(drift)} undeclared permissions)\n")
        lines.append("| Verb | API Group | Resource |")
        lines.append("|------|-----------|----------|")
        for d in drift[:limit]:
            lines.append(f"| {d['verb']} | {d['api_group']} | {d['resource']} |")
        if not full_output and len(drift) > 10:
            lines.append(f"\n*... and {len(drift) - 10} more (use --full-output)*\n")
        lines.append("")

    supply = operator_info.get("supply_chain", {})
    if supply:
        lines.append("### Supply Chain\n")
        lines.append("| Property | Value |")
        lines.append("|----------|-------|")
        lines.append(f"| Image | `{supply.get('image', operator_info.get('image', 'unknown'))}` |")
        if supply.get("catalog_source"):
            lines.append(f"| Catalog | {supply['catalog_source']} |")
        if supply.get("channel"):
            lines.append(f"| Channel | {supply['channel']} |")
        approval = supply.get("install_plan_approval", "")
        if approval:
            warning = " **WARNING: auto-deploys untrusted code**" if approval == "Automatic" else ""
            lines.append(f"| Install Plan | {approval}{warning} |")
        lines.append("")

    avail = operator_info.get("availability", {})
    if avail:
        lines.append("### Availability & Resilience\n")
        replicas = avail.get("replicas", "?")
        lines.append("| Check | Status |")
        lines.append("|-------|--------|")
        lines.append(f"| Replicas | {replicas}{' — **SINGLE POINT OF FAILURE**' if replicas <= 1 else ''} |")
        lines.append(f"| PDB | {'Yes' if avail.get('has_pdb') else 'No — **EVICTION RISK**'} |")
        lines.append(f"| Resource Limits | {'Yes' if avail.get('has_resource_limits') else 'No — **DoS RISK**'} |")
        lines.append(f"| Liveness Probe | {'Yes' if avail.get('has_liveness_probe') else 'No'} |")
        lines.append(f"| Readiness Probe | {'Yes' if avail.get('has_readiness_probe') else 'No'} |")
        lines.append("")

    operand_ns = operator_info.get("operand_namespaces", [])
    all_ns = operator_info.get("all_namespaces", operand_ns)
    lines.append(f"### Scan Scope ({len(all_ns)} namespaces)\n")
    for ns_name in all_ns:
        lines.append(f"- {ns_name}")
    lines.append("")

    # RBAC blast radius diagram
    diagram = _generate_rbac_diagram(operator_info)
    if diagram:
        lines.append("### Blast Radius Diagram\n")
        lines.append("```mermaid")
        lines.append(diagram)
        lines.append("```\n")

    return "\n".join(lines)


def _generate_rbac_diagram(operator_info):
    """Generate a Mermaid graph showing the operator's RBAC blast radius."""
    operator_name = operator_info.get("operator_name", "operator")
    sa = operator_info.get("service_accounts", ["SA"])[0]
    ns = operator_info.get("namespace", "ns")
    rbac = operator_info.get("rbac", {})
    crds = operator_info.get("crds_owned", [])

    nodes = []
    edges = []

    sa_id = "SA"
    nodes.append(f'    {sa_id}["{sa}"]')

    for crb in rbac.get("cluster_role_bindings", []):
        cr_name = crb.get("cluster_role", "")
        crb_id = f"CRB_{cr_name.replace('-', '_')[:20]}"
        nodes.append(f'    {crb_id}["{cr_name}"]')
        edges.append(f"    {sa_id} -->|ClusterRoleBinding| {crb_id}")

    ns_access = rbac.get("namespace_access", {})
    for target_ns in sorted(ns_access.keys()):
        if target_ns == "[cluster-wide]":
            ns_id = "CLUSTER"
            nodes.append('    CLUSTER(("cluster-wide"))')
        else:
            ns_id = f"NS_{target_ns.replace('-', '_')[:20]}"
            nodes.append(f'    {ns_id}["{target_ns}"]')
        edges.append(f"    {sa_id} --> {ns_id}")

    for crd in crds:
        crd_kind = crd.get("kind", "CRD")
        crd_id = f"CRD_{crd_kind}"
        nodes.append(f"    {crd_id}{{{{{crd_kind}}}}}")
        edges.append(f"    {sa_id} -->|manages| {crd_id}")

    if not edges:
        return ""

    lines = ["graph LR"]
    seen = set()
    for node in nodes:
        if node not in seen:
            seen.add(node)
            lines.append(node)
    for edge in edges:
        lines.append(edge)

    return "\n".join(lines)


def _format_operator_report_ascii(operator_info, full_output=False):
    """Format operator access map as ASCII art for terminal output."""
    lines = []
    lines.append("=" * 70)
    lines.append("OPERATOR ACCESS MAP")
    lines.append("=" * 70)
    lines.append("")
    lines.append(f"Operator:        {operator_info.get('operator_name', 'unknown')}")
    lines.append(f"Deployment:      {operator_info.get('deployment', 'unknown')}")
    lines.append(f"Namespace:       {operator_info.get('namespace', 'unknown')}")
    lines.append(f"ServiceAccount:  {', '.join(operator_info.get('service_accounts', []))}")
    lines.append(f"Image:           {operator_info.get('image', 'unknown')}")
    op_version = operator_info.get("operator_version")
    if op_version:
        lines.append(f"Version:         {op_version}")
    csv_name = operator_info.get("csv_name")
    if csv_name:
        lines.append(f"CSV:             {csv_name}")
    lines.append(f"Blast Radius:    {operator_info.get('blast_radius', 'UNKNOWN')}")

    profile = operator_info.get("operator_profile", {})
    if profile and (profile.get("display_name") or profile.get("inferred_purpose")):
        lines.append("")
        lines.append("-" * 70)
        lines.append("Operator Profile")
        lines.append("-" * 70)
        if profile.get("display_name"):
            lines.append(f"  Display Name:    {profile['display_name']}")
        if profile.get("provider"):
            lines.append(f"  Provider:        {profile['provider']}")
        if profile.get("maturity"):
            lines.append(f"  Maturity:        {profile['maturity']}")
        lines.append(f"  Purpose:         {profile.get('inferred_purpose', 'Unknown')}")
        if profile.get("data_sensitivity"):
            lines.append(f"  Data Sensitivity: {profile['data_sensitivity']}")
        if profile.get("business_impact"):
            lines.append(f"  Business Impact: {profile['business_impact']}")

    lines.append("")

    lines.append("-" * 70)
    lines.append("Namespace Access Map")
    lines.append("-" * 70)
    ns_access = operator_info.get("rbac", {}).get("namespace_access", {})
    for ns_name, access_list in sorted(ns_access.items()):
        detail = ", ".join(access_list) if isinstance(access_list, list) else str(access_list)
        lines.append(f"  {ns_name:<40} -- {detail}")
    lines.append("")

    crds = operator_info.get("crds_owned", [])
    if crds:
        cluster_crds = [c for c in crds if c.get("scope") == "Cluster"]
        lines.append("-" * 70)
        lines.append(f"CRDs Owned ({len(crds)} total, {len(cluster_crds)} cluster-scoped)")
        lines.append("-" * 70)
        for crd in crds:
            scope_tag = " [CLUSTER]" if crd.get("scope") == "Cluster" else ""
            lines.append(f"  - {crd['name']} ({crd.get('kind', '?')}){scope_tag}")
        lines.append("")

    webhooks = operator_info.get("webhooks", {})
    wh_count = len(webhooks.get("validating", [])) + len(webhooks.get("mutating", []))
    lines.append("-" * 70)
    lines.append(f"Webhooks ({wh_count})")
    lines.append("-" * 70)
    if wh_count == 0:
        lines.append("  None registered")
    else:
        for wh in webhooks.get("validating", []):
            lines.append(f"  [Validating] {wh.get('name', '?')} -> {wh.get('service', '?')}")
        for wh in webhooks.get("mutating", []):
            lines.append(f"  [Mutating] {wh.get('name', '?')} -> {wh.get('service', '?')}")
    lines.append("")

    dangerous = operator_info.get("rbac", {}).get("dangerous_permissions", [])
    if dangerous:
        lines.append("-" * 70)
        lines.append(f"Dangerous Permissions ({len(dangerous)})")
        lines.append("-" * 70)
        shown = set()
        for perm in dangerous:
            key = f"{perm['resource']}-{perm['scope']}"
            if key not in shown:
                shown.add(key)
                verbs = ", ".join(perm["verbs"])
                lines.append(
                    f"  [{perm['severity']}] {perm['resource']} ({verbs}) - {perm['scope']} - {perm['reason']}"
                )
        lines.append("")

    drift = operator_info.get("rbac_drift", [])
    if drift:
        limit = len(drift) if full_output else min(10, len(drift))
        lines.append("-" * 70)
        lines.append(f"RBAC Drift — CSV vs Actual ({len(drift)} undeclared permissions)")
        lines.append("-" * 70)
        for d in drift[:limit]:
            lines.append(f"  UNDECLARED: {d['verb']} {d['api_group']}/{d['resource']}")
        if not full_output and len(drift) > 10:
            lines.append(f"  ... and {len(drift) - 10} more (use --full-output)")
        lines.append("")

    supply = operator_info.get("supply_chain", {})
    if supply:
        lines.append("-" * 70)
        lines.append("Supply Chain")
        lines.append("-" * 70)
        lines.append(f"  Image:           {supply.get('image', operator_info.get('image', 'unknown'))}")
        if supply.get("catalog_source"):
            lines.append(f"  Catalog:         {supply['catalog_source']}")
        if supply.get("channel"):
            lines.append(f"  Channel:         {supply['channel']}")
        approval = supply.get("install_plan_approval", "")
        if approval:
            warning = " [WARNING: auto-deploys untrusted code]" if approval == "Automatic" else ""
            lines.append(f"  Install Plan:    {approval}{warning}")
        lines.append("")

    avail = operator_info.get("availability", {})
    if avail:
        lines.append("-" * 70)
        lines.append("Availability & Resilience")
        lines.append("-" * 70)
        replicas = avail.get("replicas", "?")
        lines.append(f"  Replicas:        {replicas}{' [SINGLE POINT OF FAILURE]' if replicas <= 1 else ''}")
        lines.append(f"  PDB:             {'Yes' if avail.get('has_pdb') else 'No [EVICTION RISK]'}")
        lines.append(f"  Resource Limits: {'Yes' if avail.get('has_resource_limits') else 'No [DoS RISK]'}")
        lines.append(f"  Liveness Probe:  {'Yes' if avail.get('has_liveness_probe') else 'No'}")
        lines.append(f"  Readiness Probe: {'Yes' if avail.get('has_readiness_probe') else 'No'}")
        lines.append("")

    operand_ns = operator_info.get("operand_namespaces", [])
    lines.append("-" * 70)
    lines.append(f"Scan Scope ({len(operator_info.get('all_namespaces', operand_ns))} namespaces)")
    lines.append("-" * 70)
    for ns_name in operator_info.get("all_namespaces", operand_ns):
        lines.append(f"  - {ns_name}")
    lines.append("")
    lines.append("=" * 70)

    return "\n".join(lines)
