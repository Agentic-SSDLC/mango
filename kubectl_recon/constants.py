"""Core constants and configuration defaults."""

import shutil

VERSION = "1.4.0"
DEFAULT_CONFIG_PATH = "~/.kubectl-recon.yaml"
DEFAULT_MODEL = "gemini-2.5-pro"
ENV_API_KEY = "GEMINI_API_KEY"

OC = "oc" if shutil.which("oc") else "kubectl"

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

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
    "K8S-SEC-040": "CRPrivilegeEscalation",
    "K8S-SEC-041": "CRImageInjection",
    "K8S-SEC-042": "CRCommandInjection",
    "K8S-SEC-043": "CRHostPathInjection",
    "K8S-SEC-044": "CRServiceAccountOverride",
    "K8S-SEC-045": "OperatorConfigInjection",
    "K8S-SEC-046": "OperatorSecretInjection",
    "K8S-SEC-047": "ExposedSACanCreateCR",
    "K8S-SEC-048": "ExposedSACanModifyOperatorConfig",
    "K8S-SEC-050": "DangerousGroupBinding",
    "K8S-SEC-051": "UnauthenticatedAccess",
    "K8S-SEC-052": "SensitiveDataInConfigMap",
    "K8S-SEC-053": "ConnectionStringInConfigMap",
    "K8S-SEC-054": "DNSNameSquatting",
    "K8S-SEC-055": "ShortDNSReference",
    "K8S-SEC-056": "RBACPersistence",
    "K8S-SEC-057": "WebhookInjection",
    "K8S-SEC-058": "SubscriptionTampering",
    "K8S-SEC-059": "HostPathPersistence",
    "K8S-SEC-060": "SUIDPrivilegeEscalation",
    "K8S-SEC-061": "DangerousEffectiveCapabilities",
    "K8S-SEC-062": "WritableSensitivePaths",
    "K8S-SEC-063": "ContainerRuntimeSocket",
    "K8S-SEC-064": "CronJobPersistence",
    "K8S-SEC-065": "ImageRegistryWriteAccess",
    "K8S-SEC-066": "BuildCapability",
    "K8S-SEC-067": "AuditLogDeletion",
    "K8S-SEC-068": "ImpersonationPermission",
    "K8S-SEC-069": "UnusedSecret",
    "K8S-SEC-070": "SecretEncryptionAtRest",
}
