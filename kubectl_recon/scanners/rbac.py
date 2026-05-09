"""RBAC scanning for overpermissioned service accounts."""

from kubectl_recon.client import auth_can_i, get_json, get_single_json


def scan_rbac(namespace=None, all_namespaces=False):
    """Scan RBAC for overpermissioned service accounts, cluster-admin bindings, and wildcard roles."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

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
                    findings["IMPORTANT"].append(
                        f"⚠️  {sa_id}: Wildcard RBAC role '{role_name}' grants * resources and * verbs via ClusterRoleBinding"
                    )
                    break

            for rule in rules:
                resources = rule.get("resources", [])
                verbs = rule.get("verbs", [])

                if "secrets" in resources and any(v in verbs for v in ["get", "list", "watch"]):
                    findings["IMPORTANT"].append(
                        f"⚠️  {sa_id}: SA has cluster-wide secret read access via role '{role_name}'"
                    )
                    break

            for rule in rules:
                resources = rule.get("resources", [])
                verbs = rule.get("verbs", [])

                if any(r in resources for r in ["pods/exec", "pods/attach"]):
                    findings["IMPORTANT"].append(f"⚠️  {sa_id}: SA has pod exec/attach access via role '{role_name}'")
                    break

            for rule in rules:
                verbs = rule.get("verbs", [])
                if any(v in verbs for v in ["bind", "impersonate", "escalate"]):
                    esc_verbs = [v for v in verbs if v in ("bind", "impersonate", "escalate")]
                    findings["MODERATE"].append(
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
                    findings["MODERATE"].append(
                        f"⚠️  {s_ns}/default: Default SA has non-default RoleBinding '{rb_name}' to role '{role_name}'"
                    )

    # Check Group and User subjects in ClusterRoleBindings
    dangerous_groups = {"system:authenticated", "system:unauthenticated", "system:serviceaccounts"}
    for crb in all_crbs:
        crb_name = crb.get("metadata", {}).get("name", "")
        role_ref = crb.get("roleRef", {})
        role_name = role_ref.get("name", "")

        for subject in crb.get("subjects", []):
            s_kind = subject.get("kind", "")
            s_name = subject.get("name", "")

            if s_kind == "Group" and s_name in dangerous_groups:
                cr = cluster_roles.get(role_name, {})
                rules = cr.get("rules", [])
                has_write = any(
                    any(v in rule.get("verbs", []) for v in ["create", "update", "patch", "delete", "*"])
                    for rule in rules
                )
                if role_name == "cluster-admin":
                    findings["CRITICAL"].append(
                        f"🚨 Group '{s_name}': Bound to cluster-admin via ClusterRoleBinding '{crb_name}' "
                        f"- Every authenticated user has full cluster access"
                    )
                elif has_write:
                    findings["IMPORTANT"].append(
                        f"⚠️  Group '{s_name}': Bound to role '{role_name}' via ClusterRoleBinding '{crb_name}' "
                        f"- Broad group has write permissions cluster-wide"
                    )
                elif s_name == "system:unauthenticated":
                    findings["IMPORTANT"].append(
                        f"⚠️  Group 'system:unauthenticated': Bound to role '{role_name}' via '{crb_name}' "
                        f"- Unauthenticated users have cluster access"
                    )

            elif s_kind == "User" and role_name == "cluster-admin":
                findings["IMPORTANT"].append(
                    f"⚠️  User '{s_name}': Bound to cluster-admin via ClusterRoleBinding '{crb_name}'"
                )

    # Check Group subjects in RoleBindings
    for rb in all_rbs:
        rb_name = rb.get("metadata", {}).get("name", "")
        rb_ns = rb.get("metadata", {}).get("namespace", "")
        role_ref = rb.get("roleRef", {})
        role_name = role_ref.get("name", "")

        for subject in rb.get("subjects", []):
            s_kind = subject.get("kind", "")
            s_name = subject.get("name", "")

            if s_kind == "Group" and s_name in dangerous_groups:
                findings["MODERATE"].append(
                    f"⚠️  Group '{s_name}': Bound to role '{role_name}' via RoleBinding '{rb_name}' in {rb_ns} "
                    f"- Broad group has namespace-level access"
                )

    # Check for aggregate ClusterRoles (silently inherit permissions via label selectors)
    for cr in cluster_roles_list:
        cr_name = cr.get("metadata", {}).get("name", "")
        agg_rule = cr.get("aggregationRule", {})
        selectors = agg_rule.get("clusterRoleSelectors", [])
        if selectors:
            effective_rules = cr.get("rules") or []
            has_dangerous = any(
                "*" in (rule.get("resources") or []) or "*" in (rule.get("verbs") or []) for rule in effective_rules
            )
            if has_dangerous:
                findings["MODERATE"].append(
                    f"⚠️  ClusterRole '{cr_name}': Aggregate role with {len(selectors)} selector(s) "
                    f"-- Inherits permissions from matching roles. Effective rules include wildcard access. "
                    f"Adding a new ClusterRole with matching labels silently expands this role's permissions."
                )

    total = sum(len(v) for v in findings.values())
    summary = f"--- RBAC SCAN ---\nChecked {len(sa_names)} service accounts, {checked_bindings} cluster role bindings\n"
    if total:
        summary += f"Found {total} RBAC issue(s)\n"
    else:
        summary += "No RBAC issues found\n"
    return summary, findings, None


def scan_configmap_content(namespace=None, all_namespaces=False):
    """Scan ConfigMap content for sensitive data, connection strings, and architecture reveals."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    configmaps = get_json("configmaps", namespace=namespace, all_namespaces=all_namespaces)

    sensitive_patterns = {
        "password": "PASSWORD",
        "passwd": "PASSWORD",
        "secret": "SECRET",
        "api_key": "API_KEY",
        "apikey": "API_KEY",
        "token": "TOKEN",
        "private_key": "PRIVATE_KEY",
        "connection_string": "CONNECTION_STRING",
        "database_url": "DATABASE_URL",
        "dsn": "DSN",
        "jdbc:": "JDBC_URL",
        "mongodb://": "MONGODB_URL",
        "postgres://": "POSTGRES_URL",
        "mysql://": "MYSQL_URL",
        "redis://": "REDIS_URL",
        "amqp://": "AMQP_URL",
    }

    for cm in configmaps:
        cm_name = cm.get("metadata", {}).get("name", "")
        cm_ns = cm.get("metadata", {}).get("namespace", namespace or "default")
        cm_id = f"{cm_ns}/{cm_name}"
        data = cm.get("data", {})

        for key, value in data.items():
            if not isinstance(value, str):
                continue
            combined = f"{key.lower()}={value.lower()}"

            for pattern, label in sensitive_patterns.items():
                if pattern in combined:
                    if "://" in value and any(
                        proto in value.lower() for proto in ["postgres", "mysql", "mongodb", "redis", "amqp", "jdbc"]
                    ):
                        findings["IMPORTANT"].append(
                            f"⚠️  {cm_id}: ConfigMap key '{key}' contains database/service connection string ({label})"
                        )
                    elif pattern in key.lower() and value.strip():
                        findings["MODERATE"].append(
                            f"⚠️  {cm_id}: ConfigMap key '{key}' may contain sensitive data ({label}) "
                            f"- Should be in a Secret, not ConfigMap"
                        )
                    break

    total = sum(len(v) for v in findings.values())
    summary = f"--- CONFIGMAP CONTENT SCAN ---\nScanned {len(configmaps)} ConfigMaps\n"
    if total:
        summary += f"Found {total} issue(s)\n"
    else:
        summary += "No sensitive data found in ConfigMaps\n"
    return summary, findings, None


def scan_finalizers_and_leases(namespace=None, all_namespaces=False):
    """Check for finalizer abuse potential and leader election leases."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    pods = get_json("pods", namespace=namespace, all_namespaces=all_namespaces)
    for pod in pods:
        finalizers = pod.get("metadata", {}).get("finalizers", [])
        if finalizers:
            pod_name = pod.get("metadata", {}).get("name", "")
            pod_ns = pod.get("metadata", {}).get("namespace", namespace or "default")
            findings["INFO"].append(
                f"ℹ️  {pod_ns}/{pod_name}: Has finalizer(s): {', '.join(finalizers)} "
                f"- Deletion can be blocked if finalizer controller is unavailable"
            )

    namespaces_to_check = [namespace] if namespace and not all_namespaces else []
    if all_namespaces:
        ns_list = get_json("namespaces")
        namespaces_to_check = [ns.get("metadata", {}).get("name", "") for ns in ns_list]

    for ns in namespaces_to_check:
        leases = get_json("leases", namespace=ns)
        for lease in leases:
            lease_name = lease.get("metadata", {}).get("name", "")
            holder = lease.get("spec", {}).get("holderIdentity", "unknown")
            if "operator" in lease_name.lower() or "controller" in lease_name.lower():
                findings["INFO"].append(
                    f"ℹ️  {ns}/{lease_name}: Leader election lease held by '{holder}' "
                    f"- Deleting this lease forces leader re-election (potential disruption)"
                )

    total = sum(len(v) for v in findings.values())
    summary = "--- FINALIZER & LEASE SCAN ---\n"
    if total:
        summary += f"Found {total} item(s)\n"
    else:
        summary += "No notable finalizers or leases found\n"
    return summary, findings, None


def scan_advanced_permissions(namespace=None, all_namespaces=False):
    """Check for MITRE ATT&CK-relevant permissions: CronJob, image push, builds, audit, impersonation."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    namespaces_to_check = [namespace] if namespace and not all_namespaces else []
    if all_namespaces:
        ns_list = get_json("namespaces")
        namespaces_to_check = [ns.get("metadata", {}).get("name", "") for ns in ns_list]

    for ns in namespaces_to_check or [namespace or "default"]:
        sas = get_json("serviceaccounts", namespace=ns)
        for sa_obj in sas:
            sa_name = sa_obj.get("metadata", {}).get("name", "")
            if sa_name == "default":
                continue

            if auth_can_i("create", "cronjobs", sa_namespace=ns, sa_name=sa_name):
                findings["IMPORTANT"].append(
                    f"⚠️  {ns}/{sa_name}: SA can create CronJobs -- scheduled persistence possible [K8S-SEC-064]"
                )

            if auth_can_i("create", "builds", sa_namespace=ns, sa_name=sa_name) or auth_can_i(
                "create", "buildconfigs", sa_namespace=ns, sa_name=sa_name
            ):
                findings["IMPORTANT"].append(
                    f"⚠️  {ns}/{sa_name}: SA can create Builds/BuildConfigs -- code execution during build [K8S-SEC-066]"
                )

            if auth_can_i("impersonate", "users", sa_namespace=ns, sa_name=sa_name) or auth_can_i(
                "impersonate", "serviceaccounts", sa_namespace=ns, sa_name=sa_name
            ):
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{sa_name}: SA has impersonation permissions -- can act as any identity [K8S-SEC-068]"
                )

    if auth_can_i("push", "imagestreams/layers", sa_namespace=namespace):
        findings["IMPORTANT"].append(
            f"⚠️  {namespace or 'cluster'}: SA can push images to internal registry -- supply chain risk [K8S-SEC-065]"
        )

    if auth_can_i("delete", "events", sa_namespace=namespace):
        findings["IMPORTANT"].append(f"⚠️  {namespace or 'cluster'}: SA can delete events -- can cover tracks [K8S-SEC-067]")

    total = sum(len(v) for v in findings.values())
    summary = "--- ADVANCED PERMISSION SCAN ---\n"
    if total:
        summary += f"Found {total} MITRE ATT&CK-relevant permission(s)\n"
    else:
        summary += "No dangerous advanced permissions found\n"
    return summary, findings, None


def scan_cluster_security(namespace=None, all_namespaces=False):
    """Check cluster-level security: encryption at rest, unused secrets."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    apiserver = get_single_json("apiserver", "cluster")
    if apiserver:
        encryption = apiserver.get("spec", {}).get("encryption", {})
        enc_type = encryption.get("type", "")
        if not enc_type or enc_type == "identity":
            findings["IMPORTANT"].append(
                "⚠️  Cluster: Secret encryption at rest is not enabled -- secrets stored in plaintext in etcd [K8S-SEC-070]"
            )
        elif enc_type:
            findings["INFO"].append(f"ℹ️  Cluster: Encryption at rest enabled (type: {enc_type})")

    target_ns = namespace or "default"
    if not all_namespaces:
        ns_list = [target_ns]
    else:
        ns_list = [ns.get("metadata", {}).get("name", "") for ns in get_json("namespaces")]

    for ns in ns_list:
        secrets = get_json("secrets", namespace=ns)
        pods = get_json("pods", namespace=ns)

        referenced_secrets = set()
        for pod in pods:
            spec = pod.get("spec", {})
            for vol in spec.get("volumes", []):
                if vol.get("secret"):
                    referenced_secrets.add(vol["secret"].get("secretName", ""))
            for container in spec.get("containers", []):
                for env in container.get("env", []):
                    ref = env.get("valueFrom", {}).get("secretKeyRef", {})
                    if ref.get("name"):
                        referenced_secrets.add(ref["name"])
                for src in container.get("envFrom", []):
                    if src.get("secretRef"):
                        referenced_secrets.add(src["secretRef"].get("name", ""))

        for secret in secrets:
            secret_name = secret.get("metadata", {}).get("name", "")
            secret_type = secret.get("type", "")
            if "service-account-token" in secret_type or "dockercfg" in secret_type:
                continue
            if secret_name not in referenced_secrets:
                findings["LOW"].append(
                    f"ℹ️  {ns}/{secret_name}: Secret not referenced by any pod -- may be stale [K8S-SEC-069]"
                )

    total = sum(len(v) for v in findings.values())
    summary = "--- CLUSTER SECURITY SCAN ---\n"
    if total:
        summary += f"Found {total} cluster security issue(s)\n"
    else:
        summary += "No cluster security issues found\n"
    return summary, findings, None


def scan_admission_enforcement(namespace=None, all_namespaces=False):
    """Check if admission controls are actually enforcing, not just warning."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    ns_list = []
    if all_namespaces:
        ns_list = [ns.get("metadata", {}).get("name", "") for ns in get_json("namespaces")]
    else:
        ns_list = [namespace or "default"]

    for ns_name in ns_list:
        ns_objs = get_json("namespaces")
        for ns_obj in ns_objs:
            if ns_obj.get("metadata", {}).get("name", "") != ns_name:
                continue
            labels = ns_obj.get("metadata", {}).get("labels", {})
            enforce = labels.get("pod-security.kubernetes.io/enforce", "")
            warn = labels.get("pod-security.kubernetes.io/warn", "")
            audit = labels.get("pod-security.kubernetes.io/audit", "")

            if warn and not enforce:
                findings["IMPORTANT"].append(
                    f"⚠️  {ns_name}: PSA set to warn ({warn}) but not enforce "
                    f"-- dangerous pods allowed, only logged [K8S-SEC-071]"
                )
            elif audit and not enforce:
                findings["MODERATE"].append(
                    f"⚠️  {ns_name}: PSA set to audit ({audit}) but not enforce "
                    f"-- dangerous pods allowed silently [K8S-SEC-071]"
                )
            elif enforce == "privileged":
                findings["MODERATE"].append(
                    f"⚠️  {ns_name}: PSA enforce=privileged -- effectively no restriction [K8S-SEC-071]"
                )
            break

    total = sum(len(v) for v in findings.values())
    summary = "--- ADMISSION ENFORCEMENT SCAN ---\n"
    summary += f"Found {total} enforcement issue(s)\n" if total else "Admission enforcement OK\n"
    return summary, findings, None


def scan_oauth_config():
    """Check OpenShift OAuth server configuration for insecure settings."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    oauth = get_single_json("oauth", "cluster")
    if not oauth:
        return "", findings, None

    spec = oauth.get("spec", {})
    identity_providers = spec.get("identityProviders", [])

    if not identity_providers:
        findings["IMPORTANT"].append(
            "⚠️  OAuth: No identity providers configured -- cluster may allow anonymous or default auth [K8S-SEC-072]"
        )
    else:
        for idp in identity_providers:
            idp_name = idp.get("name", "unknown")
            idp_type = idp.get("type", "")
            mapping = idp.get("mappingMethod", "claim")

            if idp_type == "HTPasswd":
                findings["MODERATE"].append(
                    f"⚠️  OAuth: HTPasswd identity provider '{idp_name}' -- "
                    f"local password file, no federation or MFA [K8S-SEC-072]"
                )
            if mapping == "add":
                findings["IMPORTANT"].append(
                    f"⚠️  OAuth: Identity provider '{idp_name}' uses mappingMethod=add "
                    f"-- automatically provisions users on first login [K8S-SEC-072]"
                )

    token_config = spec.get("tokenConfig", {})
    access_token_max = token_config.get("accessTokenMaxAgeSeconds", 0)
    if access_token_max == 0 or access_token_max > 86400:
        findings["MODERATE"].append(
            "⚠️  OAuth: Access token max age is >24h or unlimited -- "
            "stolen tokens remain valid for extended periods [K8S-SEC-072]"
        )

    total = sum(len(v) for v in findings.values())
    summary = "--- OAUTH CONFIGURATION SCAN ---\n"
    summary += f"Found {total} OAuth issue(s)\n" if total else "OAuth configuration OK\n"
    return summary, findings, None


def scan_token_lifetime(namespace=None, all_namespaces=False):
    """Check for legacy long-lived SA tokens that don't expire."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    ns_list = []
    if all_namespaces:
        ns_list = [ns.get("metadata", {}).get("name", "") for ns in get_json("namespaces")]
    else:
        ns_list = [namespace or "default"]

    for ns in ns_list:
        secrets = get_json("secrets", namespace=ns)
        for secret in secrets:
            secret_name = secret.get("metadata", {}).get("name", "")
            secret_type = secret.get("type", "")
            annotations = secret.get("metadata", {}).get("annotations", {})

            if secret_type == "kubernetes.io/service-account-token":
                sa_name = annotations.get("kubernetes.io/service-account.name", "unknown")
                findings["MODERATE"].append(
                    f"⚠️  {ns}/{secret_name}: Legacy non-expiring SA token for '{sa_name}' "
                    f"-- stolen tokens valid indefinitely [K8S-SEC-073]"
                )

    total = sum(len(v) for v in findings.values())
    summary = "--- TOKEN LIFETIME SCAN ---\n"
    summary += f"Found {total} long-lived token(s)\n" if total else "No legacy tokens found\n"
    return summary, findings, None
