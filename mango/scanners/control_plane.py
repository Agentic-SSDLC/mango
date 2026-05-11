"""Managed control plane security scanning for ROSA/ARO/managed OpenShift."""

import sys

from mango.client import auth_can_i, get_json, get_single_json


def scan_control_plane(namespace=None, all_namespaces=False):
    """Check managed control plane configuration and attack scenarios.

    Queries OpenShift API for control plane settings that can't be checked
    by node-level tools like kube-bench on managed clusters.
    """
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    print("🔒 Scanning control plane configuration...", file=sys.stderr)

    _check_audit_logging(findings)
    _check_ingress_controller(findings)
    _check_proxy_config(findings)
    _check_node_isolation(findings, namespace, all_namespaces)
    _check_runlevel_bypass(findings, namespace, all_namespaces)

    total = sum(len(v) for v in findings.values())
    summary = "--- CONTROL PLANE SCAN ---\n"
    summary += f"Found {total} control plane issue(s)\n" if total else "Control plane configuration OK\n"
    return summary, findings, None


def scan_managed_service_attacks(namespace=None, all_namespaces=False):
    """Check if SAs can abuse managed service resources for persistence/escalation.

    Tests 7 managed service attack scenarios via auth_can_i.
    """
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}

    print("🔒 Testing managed service attack scenarios...", file=sys.stderr)

    ns_list = []
    if all_namespaces:
        ns_list = [ns.get("metadata", {}).get("name", "") for ns in get_json("namespaces")]
    else:
        ns_list = [namespace or "default"]

    for ns in ns_list:
        sas = get_json("serviceaccounts", namespace=ns)
        for sa_obj in sas:
            sa_name = sa_obj.get("metadata", {}).get("name", "")
            if sa_name == "default":
                continue

            sa_id = f"{ns}/{sa_name}"

            if auth_can_i("create", "oauthclients", sa_namespace=ns, sa_name=sa_name):
                findings["CRITICAL"].append(
                    f"🚨 {sa_id}: SA can create OAuthClients "
                    f"-- inject rogue OAuth client to harvest user tokens [K8S-SEC-074]"
                )

            if auth_can_i("update", "machineconfigs", sa_namespace=ns, sa_name=sa_name):
                findings["CRITICAL"].append(
                    f"🚨 {sa_id}: SA can modify MachineConfigs "
                    f"-- plant SSH keys/cron on nodes at next reboot [K8S-SEC-075]"
                )

            if auth_can_i("update", "clusterversions", sa_namespace=ns, sa_name=sa_name):
                findings["IMPORTANT"].append(
                    f"⚠️  {sa_id}: SA can modify ClusterVersion "
                    f"-- force downgrade or change update channel [K8S-SEC-076]"
                )

            if auth_can_i("create", "silences", sa_namespace=ns, sa_name=sa_name) or auth_can_i(
                "update", "alertmanagerconfigs", sa_namespace=ns, sa_name=sa_name
            ):
                findings["IMPORTANT"].append(
                    f"⚠️  {sa_id}: SA can suppress Alertmanager alerts "
                    f"-- hide ongoing compromise from monitoring [K8S-SEC-077]"
                )

            if auth_can_i("update", "ingresscontrollers", sa_namespace=ns, sa_name=sa_name):
                findings["IMPORTANT"].append(
                    f"⚠️  {sa_id}: SA can modify IngressController "
                    f"-- MitM via wildcard certs or backend redirect [K8S-SEC-078]"
                )

            if auth_can_i("update", "images.config.openshift.io", sa_namespace=ns, sa_name=sa_name):
                findings["CRITICAL"].append(
                    f"🚨 {sa_id}: SA can modify image config "
                    f"-- redirect all image pulls to attacker registry [K8S-SEC-079]"
                )

            if auth_can_i("create", "prometheusrules", sa_namespace=ns, sa_name=sa_name) or auth_can_i(
                "create", "servicemonitors", sa_namespace=ns, sa_name=sa_name
            ):
                findings["IMPORTANT"].append(
                    f"⚠️  {sa_id}: SA can create PrometheusRules/ServiceMonitors "
                    f"-- inject credential-scraping monitoring targets [K8S-SEC-080]"
                )

    total = sum(len(v) for v in findings.values())
    summary = "--- MANAGED SERVICE ATTACK SCAN ---\n"
    summary += f"Found {total} managed service attack(s)\n" if total else "No managed service attacks found\n"
    return summary, findings, None


def _check_audit_logging(findings):
    apiserver = get_single_json("apiserver", "cluster")
    if not apiserver:
        return

    audit = apiserver.get("spec", {}).get("audit", {})
    profile = audit.get("profile", "")

    if not profile or profile == "None":
        findings["IMPORTANT"].append(
            "⚠️  Cluster: API server audit logging is disabled or not configured "
            "-- cannot detect unauthorized access [K8S-SEC-083]"
        )
    elif profile == "Default":
        findings["INFO"].append("ℹ️  Cluster: API server audit profile is Default (basic metadata logging)")
    elif profile in ("WriteRequestBodies", "AllRequestBodies"):
        findings["INFO"].append(f"ℹ️  Cluster: API server audit profile is {profile} (detailed logging)")


def _check_ingress_controller(findings):
    ingress_controllers = get_json("ingresscontrollers", namespace="openshift-ingress-operator")
    for ic in ingress_controllers:
        ic_name = ic.get("metadata", {}).get("name", "default")
        spec = ic.get("spec", {})

        default_cert = spec.get("defaultCertificate", {})
        if not default_cert.get("name"):
            findings["MODERATE"].append(
                f"⚠️  IngressController '{ic_name}': Using auto-generated default certificate "
                f"-- clients may not trust it"
            )

        tls_profile = spec.get("tlsSecurityProfile", {})
        tls_type = tls_profile.get("type", "")
        if tls_type == "Old":
            findings["IMPORTANT"].append(
                f"⚠️  IngressController '{ic_name}': TLS profile is 'Old' -- allows weak ciphers and legacy TLS versions"
            )


def _check_proxy_config(findings):
    proxy = get_single_json("proxy", "cluster")
    if not proxy:
        return

    spec = proxy.get("spec", {})
    http_proxy = spec.get("httpProxy", "")
    https_proxy = spec.get("httpsProxy", "")
    no_proxy = spec.get("noProxy", "")

    if http_proxy and not https_proxy:
        findings["MODERATE"].append(
            "⚠️  Cluster proxy: HTTP proxy configured without HTTPS proxy -- egress traffic may not be encrypted"
        )

    if no_proxy and "*" in no_proxy:
        findings["IMPORTANT"].append(
            "⚠️  Cluster proxy: noProxy contains wildcard '*' -- proxy is effectively bypassed for all traffic"
        )


def _check_node_isolation(findings, namespace, all_namespaces):
    nodes = get_json("nodes")
    master_nodes = set()
    for node in nodes:
        labels = node.get("metadata", {}).get("labels", {})
        if "node-role.kubernetes.io/master" in labels or "node-role.kubernetes.io/control-plane" in labels:
            master_nodes.add(node.get("metadata", {}).get("name", ""))

    if not master_nodes:
        return

    ns_list = []
    if all_namespaces:
        ns_list = [ns.get("metadata", {}).get("name", "") for ns in get_json("namespaces")]
    else:
        ns_list = [namespace or "default"]

    for ns in ns_list:
        pods = get_json("pods", namespace=ns)
        for pod in pods:
            pod_name = pod.get("metadata", {}).get("name", "")
            node_name = pod.get("spec", {}).get("nodeName", "")
            if node_name in master_nodes:
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{pod_name}: Workload running on control plane node '{node_name}' "
                    f"-- proximity to etcd and API server [K8S-SEC-081]"
                )

            tolerations = pod.get("spec", {}).get("tolerations", [])
            for tol in tolerations:
                key = tol.get("key", "")
                if key in ("node-role.kubernetes.io/master", "node-role.kubernetes.io/control-plane"):
                    findings["IMPORTANT"].append(
                        f"⚠️  {ns}/{pod_name}: Pod has control plane toleration '{key}' "
                        f"-- can be scheduled on master nodes [K8S-SEC-082]"
                    )
                    break
                if not key and tol.get("operator") == "Exists":
                    findings["MODERATE"].append(
                        f"⚠️  {ns}/{pod_name}: Pod has wildcard toleration (all taints) "
                        f"-- can be scheduled anywhere including control plane [K8S-SEC-082]"
                    )
                    break


RUNLEVEL_SYSTEM_NAMESPACES = {
    "default", "kube-system", "kube-public",
    "openshift", "openshift-infra", "openshift-node",
}


def _check_runlevel_bypass(findings, namespace, all_namespaces):
    namespaces = get_json("namespaces")
    if not namespaces:
        return

    for ns_obj in namespaces:
        ns_name = ns_obj.get("metadata", {}).get("name", "")
        labels = ns_obj.get("metadata", {}).get("labels", {})
        run_level = labels.get("openshift.io/run-level")

        if run_level is None:
            continue
        if run_level not in ("0", "1"):
            continue

        if ns_name in RUNLEVEL_SYSTEM_NAMESPACES or ns_name.startswith("openshift-"):
            findings["INFO"].append(
                f"ℹ️  {ns_name}: openshift.io/run-level={run_level} "
                f"-- all admission bypassed (SCC, ImagePolicy, ResourceQuota). "
                f"Expected for platform components [K8S-SEC-099]"
            )
            continue

        findings["CRITICAL"].append(
            f"🚨 {ns_name}: openshift.io/run-level={run_level} set on non-system namespace "
            f"-- ALL admission bypassed (SCC, ImagePolicy, ResourceQuota, SCCExecRestrictions). "
            f"Pods in this namespace run with no security restrictions [K8S-SEC-099]"
        )

    ns_list = []
    if all_namespaces:
        ns_list = [ns.get("metadata", {}).get("name", "") for ns in namespaces]
    else:
        ns_list = [namespace or "default"]

    for ns in ns_list:
        sas = get_json("serviceaccounts", namespace=ns)
        for sa_obj in sas:
            sa_name = sa_obj.get("metadata", {}).get("name", "")
            if sa_name == "default":
                continue

            can_create_ns = auth_can_i("create", "namespaces", sa_namespace=ns, sa_name=sa_name)
            can_label_ns = auth_can_i("update", "namespaces", sa_namespace=ns, sa_name=sa_name)

            if can_create_ns:
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{sa_name}: SA can create namespaces "
                    f"-- can set openshift.io/run-level to bypass all admission controls [K8S-SEC-100]"
                )
            elif can_label_ns:
                findings["IMPORTANT"].append(
                    f"⚠️  {ns}/{sa_name}: SA can update namespaces "
                    f"-- can add openshift.io/run-level label to bypass admission controls [K8S-SEC-100]"
                )
