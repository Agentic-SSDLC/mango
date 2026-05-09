"""Security constants — capabilities, paths, registries, SCCs, patterns."""

DEFAULT_LOG_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z-_]{35}",
    "Private Key Header": r"-----BEGIN [A-Z]+ PRIVATE KEY-----",
    "Generic Password/Token": r"(?i)(password|secret|token|api[_-]key|access[_-]key)\s*[:=]\s*[\w\-\.]+",
}

# Resources to explicitly ignore to save tokens (High volume, low security signal)
IGNORED_RESOURCES = ["events", "endpoints", "endpointslices", "componentstatuses", "apiservices"]

# Security-critical cluster resources to always check
CLUSTER_RESOURCES = [
    "nodes",
    "clusterroles",
    "clusterrolebindings",
    "validatingwebhookconfigurations",
    "mutatingwebhookconfigurations",
]

# Dangerous Linux capabilities that should be flagged
DANGEROUS_CAPABILITIES = [
    # Container escape / host compromise
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_PTRACE",
    "SYS_BOOT",
    "SYS_CHROOT",
    "MKNOD",
    # Privilege escalation
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "SETUID",
    "SETGID",
    "FOWNER",
    "CHOWN",
    # Network attacks
    "NET_ADMIN",
    "NET_RAW",
    "NET_BIND_SERVICE",
    # Evasion / resource abuse
    "AUDIT_WRITE",
    "SYS_RESOURCE",
    "KILL",
]

# Sensitive host paths that should never be mounted
SENSITIVE_HOST_PATHS = [
    "/",
    "/etc",
    "/var/run/docker.sock",
    "/var/run/crio/crio.sock",
    "/var/lib/kubelet",
    "/var/lib/docker",
    "/proc",
    "/sys",
    "/dev",
    "/host",
]

# Known untrusted/public registries
UNTRUSTED_REGISTRIES = [
    "docker.io",
    "index.docker.io",
]

# OpenShift SCCs that grant elevated privileges
PERMISSIVE_SCCS = {
    "privileged": "CRITICAL",
    "anyuid": "IMPORTANT",
    "hostaccess": "IMPORTANT",
    "hostmount-anyuid": "IMPORTANT",
    "hostmount-anyuid-v2": "IMPORTANT",
    "hostnetwork": "MODERATE",
    "hostnetwork-v2": "MODERATE",
    "node-exporter": "CRITICAL",
}
