"""Finding classification and location parsing."""

import re


def classify_finding(message):
    """Classify a finding message into a rule ID."""
    msg_upper = message.upper()
    if "POD SECURITY ADMISSION" in msg_upper or "PSA " in msg_upper:
        return "K8S-SEC-013"
    elif " SCC " in msg_upper or "SCC '" in msg_upper:
        return "K8S-SEC-012"
    elif "PRIVILEGED" in msg_upper:
        return "K8S-SEC-001"
    elif "HOST NETWORK" in msg_upper:
        return "K8S-SEC-002"
    elif "HOST PID" in msg_upper:
        return "K8S-SEC-003"
    elif "ROOT (UID 0)" in message:
        return "K8S-SEC-004"
    elif "PRIVILEGE ESCALATION" in msg_upper:
        return "K8S-SEC-005"
    elif "SENSITIVE HOST PATH" in msg_upper or "DOCKER.SOCK" in msg_upper:
        return "K8S-SEC-006"
    elif "LATEST" in msg_upper or "UNTAGGED" in msg_upper:
        return "K8S-SEC-007"
    elif "RESOURCE LIMIT" in msg_upper:
        return "K8S-SEC-008"
    elif "SECRET" in msg_upper and "ENV" in msg_upper:
        return "K8S-SEC-009"
    elif "NETWORKPOLIC" in msg_upper or "NETWORK POLIC" in msg_upper:
        return "K8S-SEC-011"
    elif "PULLPOLICY" in msg_upper or "PULL POLICY" in msg_upper:
        return "K8S-SEC-014"
    elif "OPERATOR SA" in msg_upper and "SECRET" in msg_upper:
        return "K8S-SEC-015"
    elif "OPERATOR SA" in msg_upper and ("CLUSTERROLE" in msg_upper or "RBAC MANIPULATION" in msg_upper):
        return "K8S-SEC-016"
    elif "CLUSTER-SCOPED CRD" in msg_upper:
        return "K8S-SEC-017"
    elif "RBAC DRIFT" in msg_upper or "UNDECLARED PERMISSION" in msg_upper:
        return "K8S-SEC-018"
    elif "INSTALLPLAN" in msg_upper and "AUTOMATIC" in msg_upper:
        return "K8S-SEC-019"
    elif "CLUSTER-ADMIN" in msg_upper and ("BINDING" in msg_upper or "BOUND" in msg_upper):
        return "K8S-SEC-031"
    elif "WILDCARD" in msg_upper and ("ROLE" in msg_upper or "RBAC" in msg_upper):
        return "K8S-SEC-032"
    elif ("BIND " in msg_upper or "IMPERSONATE" in msg_upper or "ESCALATE" in msg_upper) and "RBAC" in msg_upper:
        return "K8S-SEC-033"
    elif (
        "OVERPERMISSION" in msg_upper
        or ("SA " in msg_upper and "DANGEROUS" in msg_upper)
        or ("SA " in msg_upper and "SECRET" in msg_upper and "ACCESS" in msg_upper)
        or ("SA " in msg_upper and "EXEC" in msg_upper)
        or ("SA " in msg_upper and "WILDCARD" in msg_upper)
    ):
        return "K8S-SEC-030"
    elif "METADATA SERVICE" in msg_upper or "169.254.169.254" in message:
        return "K8S-SEC-020"
    elif "WEAK TLS" in msg_upper or "EXPIRED CERT" in msg_upper or "WEAK CIPHER" in msg_upper:
        return "K8S-SEC-021"
    elif "NETWORKPOLICY BYPASS" in msg_upper or "POLICY BYPASS" in msg_upper:
        return "K8S-SEC-022"
    elif "SA TOKEN" in msg_upper and "PERMISSION" in msg_upper:
        return "K8S-SEC-023"
    elif "CROSS-NAMESPACE" in msg_upper and ("ACCESS" in msg_upper or "REACHABLE" in msg_upper):
        return "K8S-SEC-024"
    elif "PLAINTEXT" in msg_upper or ("HTTP " in msg_upper and "NO TLS" in msg_upper):
        return "K8S-SEC-025"
    elif "KUBELET" in msg_upper and ("API" in msg_upper or "10250" in message or "10255" in message):
        return "K8S-SEC-026"
    elif "EGRESS" in msg_upper and ("UNRESTRICTED" in msg_upper or "INTERNET" in msg_upper):
        return "K8S-SEC-027"
    elif "SIDECAR BYPASS" in msg_upper or "MESH BYPASS" in msg_upper:
        return "K8S-SEC-028"
    elif "CRD EXPOSURE" in msg_upper or "CRD ACCESS" in msg_upper:
        return "K8S-SEC-029"
    elif "SUID" in msg_upper or "SGID" in msg_upper:
        return "K8S-SEC-060"
    elif (
        "CAPEFF" in msg_upper
        or "EFFECTIVE CAPABILITIES" in msg_upper
        or "DANGEROUS CAPABILITY" in msg_upper.replace("'", "")
    ):
        return "K8S-SEC-061"
    elif "WRITABLE" in msg_upper and ("CRON" in msg_upper or "SUDOERS" in msg_upper or "SSH" in msg_upper):
        return "K8S-SEC-062"
    elif (
        "DOCKER.SOCK" in msg_upper
        or "CRIO.SOCK" in msg_upper
        or "CONTAINERD.SOCK" in msg_upper
        or "RUNTIME SOCKET" in msg_upper
    ):
        return "K8S-SEC-063"
    elif "CRONJOB" in msg_upper and ("CREATE" in msg_upper or "PERSISTENCE" in msg_upper):
        return "K8S-SEC-064"
    elif "IMAGE" in msg_upper and ("PUSH" in msg_upper or "REGISTRY" in msg_upper) and "WRITE" in msg_upper:
        return "K8S-SEC-065"
    elif "BUILD" in msg_upper and ("CREATE" in msg_upper or "BUILDCONFIG" in msg_upper):
        return "K8S-SEC-066"
    elif "AUDIT" in msg_upper and ("DELETE" in msg_upper or "COVER" in msg_upper):
        return "K8S-SEC-067"
    elif "IMPERSONAT" in msg_upper:
        return "K8S-SEC-068"
    elif "UNUSED" in msg_upper and "SECRET" in msg_upper:
        return "K8S-SEC-069"
    elif "ENCRYPTION" in msg_upper and "REST" in msg_upper:
        return "K8S-SEC-070"
    elif "CROSS-TENANT" in msg_upper and ("RESOURCE" in msg_upper or "ISOLATION" in msg_upper):
        return "K8S-SEC-084"
    elif "TENANT" in msg_upper and "NETWORK" in msg_upper and "REACH" in msg_upper:
        return "K8S-SEC-085"
    elif "TENANT" in msg_upper and "API ACCESS" in msg_upper:
        return "K8S-SEC-086"
    elif "WEBHOOK" in msg_upper and ("TENANT SCOPE" in msg_upper or "CLUSTER-WIDE" in msg_upper):
        return "K8S-SEC-087"
    elif "RESOURCEQUOTA" in msg_upper or "RESOURCE QUOTA" in msg_upper:
        return "K8S-SEC-088"
    elif "LIMITRANGE" in msg_upper or "LIMIT RANGE" in msg_upper:
        return "K8S-SEC-089"
    elif "NODE SCHEDULING" in msg_upper and "ISOLATION" in msg_upper:
        return "K8S-SEC-090"
    elif "CROSS-NAMESPACE" in msg_upper and ("CRD" in msg_upper or "REFERENCE" in msg_upper):
        return "K8S-SEC-091"
    elif "INGRESS" in msg_upper and (("ANNOTATION" in msg_upper and "INTERFERENCE" in msg_upper) or "SNIPPET" in msg_upper):
        return "K8S-SEC-092"
    elif "DEFAULT-DENY" in msg_upper and "TENANT" in msg_upper:
        return "K8S-SEC-093"
    elif "CROSS-TENANT" in msg_upper and "NETWORK" in msg_upper and "ALLOWED" in msg_upper:
        return "K8S-SEC-094"
    elif "KERNEL" in msg_upper and ("CVE" in msg_upper or "CONTAINER ESCAPE" in msg_upper):
        return "K8S-SEC-095"
    elif "PEERAUTHENTICATION" in msg_upper and ("MTLS" in msg_upper or "PERMISSIVE" in msg_upper or "DISABLE" in msg_upper):
        return "K8S-SEC-096"
    elif "AUTHORIZATIONPOLICY" in msg_upper and ("ALLOW" in msg_upper or "EMPTY" in msg_upper):
        return "K8S-SEC-097"
    elif "SIDECAR" in msg_upper and ("INJECTION" in msg_upper or "ISTIO-PROXY" in msg_upper or "MISSING" in msg_upper):
        return "K8S-SEC-098"
    elif "FILE CAPABILIT" in msg_upper or "GETCAP" in msg_upper or ("CAP_SETUID" in msg_upper and "FILE" in msg_upper):
        return "K8S-SEC-101"
    elif "CLOUD CREDENTIAL" in msg_upper or (".AWS/" in msg_upper and "CREDENTIAL" in msg_upper) or "KUBECONFIG" in msg_upper:
        return "K8S-SEC-102"
    elif ("PRIVATE KEY" in msg_upper or "SSH" in msg_upper) and ("ACCESSIBLE" in msg_upper or "EXPOSURE" in msg_upper or "ID_RSA" in msg_upper):
        return "K8S-SEC-103"
    elif ("APP CONFIG" in msg_upper or ".ENV" in msg_upper or "APPLICATION.YML" in msg_upper) and ("CREDENTIAL" in msg_upper or "EMBEDDED" in msg_upper):
        return "K8S-SEC-104"
    elif "SHELL HISTORY" in msg_upper or ("BASH_HISTORY" in msg_upper and "CREDENTIAL" in msg_upper):
        return "K8S-SEC-105"
    elif "GIT" in msg_upper and ("CREDENTIAL" in msg_upper or "REMOTE URL" in msg_upper or "SOURCE CODE" in msg_upper):
        return "K8S-SEC-106"
    elif "DATABASE CREDENTIAL" in msg_upper or ".PGPASS" in msg_upper or ".MY.CNF" in msg_upper:
        return "K8S-SEC-107"
    elif "RUN-LEVEL" in msg_upper or "RUNLEVEL" in msg_upper or "RUN.LEVEL" in msg_upper:
        if "CREATE" in msg_upper or "UPDATE" in msg_upper or "ESCALAT" in msg_upper:
            return "K8S-SEC-100"
        return "K8S-SEC-099"
    return "K8S-SEC-999"


def parse_finding_location(finding):
    """Parse a finding string into (namespace, pod, container, message) or None."""
    match = re.match(r"^[🚨⚠️ℹ️️]+\s*([^:]+):\s*(.+)$", finding)
    if not match:
        return None

    location_str = match.group(1).strip()
    message = match.group(2).strip()

    namespace = "unknown"
    pod = "unknown"
    container = None

    if "/" in location_str:
        parts = location_str.split("/", 1)
        namespace = parts[0]
        remainder = parts[1]

        if "[" in remainder:
            pod_match = re.match(r"([^\[]+)\[([^\]]+)\]", remainder)
            if pod_match:
                pod = pod_match.group(1)
                container = pod_match.group(2)
        else:
            pod = remainder
    else:
        namespace = location_str
        pod = ""

    return namespace, pod, container, message


SARIF_RULE_NAMES = {
    "K8S-SEC-001": "PrivilegedContainer",
    "K8S-SEC-002": "HostNetworkAccess",
    "K8S-SEC-003": "HostPIDAccess",
    "K8S-SEC-004": "RunningAsRoot",
    "K8S-SEC-005": "PrivilegeEscalation",
    "K8S-SEC-006": "SensitiveHostPath",
    "K8S-SEC-007": "LatestTag",
    "K8S-SEC-008": "NoResourceLimits",
    "K8S-SEC-009": "SecretInEnvVar",
    "K8S-SEC-010": "LogSecretExposure",
    "K8S-SEC-011": "MissingNetworkPolicy",
    "K8S-SEC-012": "PermissiveSCC",
    "K8S-SEC-013": "WeakPodSecurityAdmission",
    "K8S-SEC-014": "InsecurePullPolicy",
    "K8S-SEC-015": "OverpermissionedOperatorSA",
    "K8S-SEC-016": "OperatorRBACManipulation",
    "K8S-SEC-017": "ClusterScopedCRD",
    "K8S-SEC-018": "OperatorRBACDrift",
    "K8S-SEC-019": "AutomaticInstallPlan",
    "K8S-SEC-030": "OverpermissionedServiceAccount",
    "K8S-SEC-031": "ClusterAdminBinding",
    "K8S-SEC-032": "WildcardRBACRole",
    "K8S-SEC-033": "EscalationPermissions",
    "K8S-SEC-020": "MetadataServiceAccessible",
    "K8S-SEC-021": "WeakInternalTLS",
    "K8S-SEC-022": "NetworkPolicyBypass",
    "K8S-SEC-023": "ExcessiveServiceAccountPermissions",
    "K8S-SEC-024": "CrossNamespaceAccess",
    "K8S-SEC-025": "PlaintextInternalService",
    "K8S-SEC-026": "KubeletAPIAccessible",
    "K8S-SEC-027": "UnrestrictedEgress",
    "K8S-SEC-028": "SidecarBypass",
    "K8S-SEC-029": "OperatorCRDExposure",
    "K8S-SEC-084": "CrossTenantResourceAccess",
    "K8S-SEC-085": "TenantNetworkReach",
    "K8S-SEC-086": "TenantAPIAccess",
    "K8S-SEC-087": "WebhookCrossTenantScope",
    "K8S-SEC-088": "MissingResourceQuota",
    "K8S-SEC-089": "MissingLimitRange",
    "K8S-SEC-090": "NoNodeSchedulingIsolation",
    "K8S-SEC-091": "CrossNamespaceCRDReference",
    "K8S-SEC-092": "IngressAnnotationInterference",
    "K8S-SEC-093": "MissingDefaultDenyPerTenant",
    "K8S-SEC-094": "CrossTenantNetworkAllowed",
    "K8S-SEC-095": "KernelContainerEscapeCVE",
    "K8S-SEC-096": "WeakMeshMTLS",
    "K8S-SEC-097": "OverlyPermissiveAuthzPolicy",
    "K8S-SEC-098": "MissingSidecarInjection",
    "K8S-SEC-099": "RunLevelAdmissionBypass",
    "K8S-SEC-100": "NamespaceRunLevelEscalation",
    "K8S-SEC-101": "DangerousFileCapabilities",
    "K8S-SEC-102": "CloudCredentialExposure",
    "K8S-SEC-103": "PrivateKeyExposure",
    "K8S-SEC-104": "EmbeddedAppCredentials",
    "K8S-SEC-105": "ShellHistoryCredentials",
    "K8S-SEC-106": "GitCredentialExposure",
    "K8S-SEC-107": "DatabaseCredentialFiles",
}
