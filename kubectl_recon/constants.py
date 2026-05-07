"""Constants, compliance mappings, and configuration defaults."""

import shutil

VERSION = "1.1.0"
DEFAULT_CONFIG_PATH = "~/.kubectl-recon.yaml"
DEFAULT_MODEL = "gemini-2.5-pro"
ENV_API_KEY = "GEMINI_API_KEY"

import shutil
OC = "oc" if shutil.which("oc") else "kubectl"

# Default regex patterns to scan logs for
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
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_PTRACE",
    "SYS_BOOT",
    "NET_ADMIN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "SETUID",
    "SETGID",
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
    "anyuid": "HIGH",
    "hostaccess": "HIGH",
    "hostmount-anyuid": "HIGH",
    "hostmount-anyuid-v2": "HIGH",
    "hostnetwork": "MEDIUM",
    "hostnetwork-v2": "MEDIUM",
    "node-exporter": "CRITICAL",
}

# Finding explanations for offline mode
FINDING_EXPLANATIONS = {
    "privileged": {
        "severity": "CRITICAL",
        "why": "Privileged containers have access to all host devices and can bypass security controls",
        "impact": "Container escape, host compromise, access to all node resources",
        "attack": "Use --privileged access to load kernel modules, access raw disks, or escape to host",
        "fix": "Remove privileged: true. Use capabilities instead of full privileged access",
    },
    "hostNetwork": {
        "severity": "CRITICAL",
        "why": "Pod shares host's network namespace and can bind to any port",
        "impact": "Network sniffing, access to host services, bypass network policies",
        "attack": "Scan localhost for services, access kubelet API on port 10250, sniff traffic",
        "fix": "Remove hostNetwork: true. Use Service type LoadBalancer or Ingress instead",
    },
    "hostPID": {
        "severity": "CRITICAL",
        "why": "Pod can see and manipulate all host processes",
        "impact": "Process manipulation, credential theft from other containers, DoS",
        "attack": "Kill critical processes, inspect memory of other containers, extract secrets",
        "fix": "Remove hostPID: true unless absolutely necessary for monitoring/debugging",
    },
    "hostIPC": {
        "severity": "HIGH",
        "why": "Pod can access shared memory segments on host",
        "impact": "Access to sensitive data in shared memory, IPC-based attacks",
        "attack": "Read shared memory of other processes, potentially extract secrets",
        "fix": "Remove hostIPC: true unless required for inter-process communication",
    },
    "runAsRoot": {
        "severity": "HIGH",
        "why": "Container runs as root (UID 0), increasing impact of compromise",
        "impact": "Easier privilege escalation, more capabilities by default",
        "attack": "Exploit CVE in application, gain root shell, attempt container escape",
        "fix": "Set runAsUser to non-zero value (e.g., 10000). Use runAsNonRoot: true",
    },
    "allowPrivilegeEscalation": {
        "severity": "HIGH",
        "why": "Process can gain more privileges than parent",
        "impact": "Privilege escalation via setuid binaries",
        "attack": "Use setuid binaries to escalate from normal user to root",
        "fix": "Set allowPrivilegeEscalation: false explicitly",
    },
    "hostPath": {
        "severity": "CRITICAL",
        "why": "Direct access to host filesystem breaks container isolation",
        "impact": "Read/modify host files, escape container, persist malware",
        "attack": "Modify /etc/crontab, read /etc/shadow, write to /root/.ssh/authorized_keys",
        "fix": "Use Persistent Volumes instead. If required, mount as readOnly",
    },
    "dockerSocket": {
        "severity": "CRITICAL",
        "why": "Docker socket allows full control of container runtime",
        "impact": "Spawn new privileged containers, escape to host",
        "attack": "docker run --privileged --pid=host to escape container",
        "fix": "Never mount container runtime socket. Use Kubernetes API instead",
    },
}

# Compliance framework mapping for each SARIF rule
COMPLIANCE_MAP = {
    "K8S-SEC-001": {
        "cis_benchmark": ["5.2.1 - Minimize the admission of privileged containers"],
        "nist_800_190": ["CM-7 - Least Functionality", "SC-39 - Process Isolation"],
        "nsa_cisa": ["Section 3 - Pod Security: Containers should not run as privileged"],
        "nist_800_53": ["AC-6(9) - Least Privilege: Log Use of Privileged Functions", "AC-6(10) - Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions", "CM-7(1) - Least Functionality: Periodic Review"],
        "fedramp": ["AC-6(9) [Moderate, High]", "AC-6(10) [Moderate, High]", "CM-7(1) [Moderate, High]"],
    },
    "K8S-SEC-002": {
        "cis_benchmark": ["5.2.4 - Minimize the admission of containers with hostNetwork"],
        "nist_800_190": ["SC-7 - Boundary Protection", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict host network namespace sharing"],
        "nist_800_53": ["SC-7 - Boundary Protection", "SC-7(5) - Deny by Default / Allow by Exception", "AC-4 - Information Flow Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-003": {
        "cis_benchmark": ["5.2.2 - Minimize the admission of containers with hostPID"],
        "nist_800_190": ["SC-39 - Process Isolation", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict host PID namespace sharing"],
        "nist_800_53": ["SC-39 - Process Isolation", "AC-3 - Access Enforcement", "AC-6 - Least Privilege"],
        "fedramp": ["AC-3 [Low, Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-004": {
        "cis_benchmark": ["5.2.6 - Minimize the admission of root containers"],
        "nist_800_190": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Containers should run as non-root user"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(2) - Non-Privileged Access for Nonsecurity Functions", "CM-7(1) - Least Functionality: Periodic Review"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(2) [Moderate, High]"],
    },
    "K8S-SEC-005": {
        "cis_benchmark": ["5.2.5 - Minimize the admission of containers with allowPrivilegeEscalation"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 3 - Pod Security: Prevent privilege escalation"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(10) - Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(10) [Moderate, High]"],
    },
    "K8S-SEC-006": {
        "cis_benchmark": ["5.2.13 - Minimize the admission of containers with host path volumes"],
        "nist_800_190": ["SC-4 - Information in Shared System Resources", "SC-39 - Process Isolation"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict hostPath volume mounts"],
        "nist_800_53": ["SC-4 - Information in Shared System Resources", "SC-28 - Protection of Information at Rest", "AC-3 - Access Enforcement"],
        "fedramp": ["SC-4 [Moderate, High]", "SC-28 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-007": {
        "cis_benchmark": ["5.5.1 - Configure Image Provenance using ImagePolicyWebhook"],
        "nist_800_190": ["SI-7 - Software Integrity", "CM-2 - Baseline Configuration"],
        "nsa_cisa": ["Section 4 - Image Security: Use image digests instead of tags"],
        "nist_800_53": ["SI-7 - Software, Firmware, and Information Integrity", "SI-7(1) - Integrity Checks", "SA-12 - Supply Chain Protection", "CM-2 - Baseline Configuration"],
        "fedramp": ["SI-7 [Moderate, High]", "SI-7(1) [Moderate, High]", "CM-2 [Low, Moderate, High]"],
    },
    "K8S-SEC-008": {
        "cis_benchmark": ["5.4.1 - Ensure resource requests and limits are set"],
        "nist_800_190": ["SC-6 - Resource Availability", "AU-4 - Audit Log Storage Capacity"],
        "nsa_cisa": ["Section 3 - Pod Security: Set resource requests and limits"],
        "nist_800_53": ["SC-6 - Resource Availability", "SC-5 - Denial-of-Service Protection", "CP-2 - Contingency Plan"],
        "fedramp": ["SC-5 [Low, Moderate, High]", "SC-6 [High]"],
    },
    "K8S-SEC-009": {
        "cis_benchmark": ["5.4.1 - Prefer using secrets as files over environment variables"],
        "nist_800_190": ["SC-28 - Protection of Information at Rest", "IA-5 - Authenticator Management"],
        "nsa_cisa": ["Section 5 - Secrets Management: Mount secrets as volumes, not env vars"],
        "nist_800_53": ["SC-28 - Protection of Information at Rest", "SC-28(1) - Cryptographic Protection", "IA-5 - Authenticator Management", "IA-5(7) - No Embedded Unencrypted Static Authenticators"],
        "fedramp": ["SC-28 [Moderate, High]", "IA-5 [Low, Moderate, High]", "IA-5(7) [Moderate, High]"],
    },
    "K8S-SEC-010": {
        "cis_benchmark": ["5.1.2 - Minimize access to secrets"],
        "nist_800_190": ["AU-3 - Content of Audit Records", "SI-4 - System Monitoring"],
        "nsa_cisa": ["Section 5 - Secrets Management: Prevent secret leakage in logs"],
        "nist_800_53": ["AU-3 - Content of Audit Records", "AU-12 - Audit Record Generation", "SI-4 - System Monitoring", "SI-11 - Error Handling"],
        "fedramp": ["AU-3 [Low, Moderate, High]", "AU-12 [Low, Moderate, High]", "SI-4 [Low, Moderate, High]"],
    },
    "K8S-SEC-011": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicy is configured for all namespaces"],
        "nist_800_190": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Use NetworkPolicies to restrict traffic"],
        "nist_800_53": ["SC-7 - Boundary Protection", "SC-7(5) - Deny by Default / Allow by Exception", "AC-4 - Information Flow Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "SC-7(5) [Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-012": {
        "cis_benchmark": [],
        "nist_800_190": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Use restricted SCCs where possible"],
        "openshift": ["Use restricted or restricted-v2 SCC; avoid privileged, anyuid, hostaccess"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(9) - Least Privilege: Log Use of Privileged Functions", "CM-7 - Least Functionality"],
        "fedramp": ["AC-6 [Moderate, High]", "CM-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-013": {
        "cis_benchmark": ["5.7.1 - Create administrative boundaries using namespaces"],
        "nist_800_190": ["CM-6 - Configuration Settings", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Enforce Pod Security Standards at namespace level"],
        "nist_800_53": ["CM-6 - Configuration Settings", "CM-6(1) - Automated Management, Application, and Verification", "AC-3 - Access Enforcement"],
        "fedramp": ["CM-6 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-014": {
        "cis_benchmark": ["5.5.1 - Configure Image Provenance using ImagePolicyWebhook"],
        "nist_800_190": ["SI-7 - Software Integrity", "CM-3 - Configuration Change Control"],
        "nsa_cisa": ["Section 4 - Image Security: Ensure images are pulled from trusted sources"],
        "nist_800_53": ["SI-7 - Software, Firmware, and Information Integrity", "SI-7(1) - Integrity Checks", "CM-3 - Configuration Change Control"],
        "fedramp": ["SI-7 [Moderate, High]", "SI-7(1) [Moderate, High]", "CM-3 [Moderate, High]"],
    },
    "K8S-SEC-015": {
        "cis_benchmark": ["5.1.1 - Ensure that the cluster-admin role is only used where required"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict access to sensitive resources"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(10) [Moderate, High]"],
    },
    "K8S-SEC-016": {
        "cis_benchmark": ["5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions"],
        "nist_800_190": ["AC-6 - Least Privilege", "AC-2 - Account Management"],
        "nsa_cisa": ["Section 2 - RBAC: Prevent RBAC privilege escalation"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-2 - Account Management", "AC-3 - Access Enforcement"],
        "fedramp": ["AC-2 [Low, Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-017": {
        "cis_benchmark": [],
        "nist_800_190": ["CM-7 - Least Functionality", "SC-7 - Boundary Protection"],
        "nsa_cisa": ["Section 2 - RBAC: Understand scope of custom resources"],
        "nist_800_53": ["CM-7 - Least Functionality", "SC-7 - Boundary Protection"],
        "fedramp": ["CM-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-018": {
        "cis_benchmark": [],
        "nist_800_190": ["CM-3 - Configuration Change Control"],
        "nsa_cisa": ["Section 2 - RBAC: Audit RBAC configuration regularly"],
        "nist_800_53": ["CM-3 - Configuration Change Control", "SA-10 - Developer Configuration Management", "AU-6 - Audit Record Review"],
        "fedramp": ["CM-3 [Moderate, High]", "AU-6 [Low, Moderate, High]"],
        "openshift": ["Compare CSV-declared permissions against actual ClusterRole/Role bindings"],
    },
    "K8S-SEC-019": {
        "cis_benchmark": [],
        "nist_800_190": ["SI-7 - Software Integrity", "SA-12 - Supply Chain Protection"],
        "nsa_cisa": ["Section 4 - Image Security: Verify operator supply chain"],
        "nist_800_53": ["SI-7 - Software, Firmware, and Information Integrity", "SA-12 - Supply Chain Protection", "CM-3 - Configuration Change Control"],
        "fedramp": ["SI-7 [Moderate, High]", "CM-3 [Moderate, High]"],
        "openshift": ["Set InstallPlan approval to Manual for production operators"],
    },
    "K8S-SEC-030": {
        "cis_benchmark": ["5.1.1 - Ensure that the cluster-admin role is only used where required"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict service account permissions"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(10) [Moderate, High]"],
    },
    "K8S-SEC-031": {
        "cis_benchmark": ["5.1.1 - Ensure that the cluster-admin role is only used where required"],
        "nist_800_190": ["AC-6 - Least Privilege", "AC-2 - Account Management"],
        "nsa_cisa": ["Section 2 - RBAC: Avoid cluster-admin bindings"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-2 - Account Management", "AC-2(7) - Privileged User Accounts"],
        "fedramp": ["AC-2 [Low, Moderate, High]", "AC-6 [Moderate, High]"],
    },
    "K8S-SEC-032": {
        "cis_benchmark": ["5.1.3 - Minimize wildcard use in Roles and ClusterRoles"],
        "nist_800_190": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 2 - RBAC: Avoid wildcard permissions in roles"],
        "nist_800_53": ["AC-6 - Least Privilege", "CM-7 - Least Functionality", "AC-3 - Access Enforcement"],
        "fedramp": ["AC-6 [Moderate, High]", "CM-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-033": {
        "cis_benchmark": ["5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Prevent RBAC privilege escalation"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-3 - Access Enforcement", "AC-6(2) - Non-Privileged Access for Nonsecurity Functions"],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(2) [Moderate, High]"],
    },
    "K8S-SEC-020": {
        "cis_benchmark": [],
        "nist_800_190": ["SC-7 - Boundary Protection"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict access to cloud metadata services"],
        "nist_800_53": ["SC-7 - Boundary Protection", "AC-3 - Access Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-021": {
        "cis_benchmark": [],
        "nist_800_190": ["SC-8 - Transmission Confidentiality and Integrity"],
        "nsa_cisa": ["Section 6 - Network Separation: Encrypt all traffic"],
        "nist_800_53": ["SC-8 - Transmission Confidentiality and Integrity", "SC-8(1) - Cryptographic Protection", "SC-23 - Session Authenticity"],
        "fedramp": ["SC-8 [Moderate, High]", "SC-8(1) [Moderate, High]"],
    },
    "K8S-SEC-022": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicy is configured for all namespaces"],
        "nist_800_190": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Verify NetworkPolicy enforcement"],
        "nist_800_53": ["SC-7(5) - Deny by Default / Allow by Exception", "AC-4 - Information Flow Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-023": {
        "cis_benchmark": ["5.1.5 - Ensure that default service accounts are not actively used"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Verify actual SA permissions match declared"],
        "nist_800_53": ["AC-6 - Least Privilege", "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions"],
        "fedramp": ["AC-6 [Moderate, High]"],
    },
    "K8S-SEC-024": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicy is configured for all namespaces"],
        "nist_800_190": ["SC-7 - Boundary Protection"],
        "nsa_cisa": ["Section 6 - Network Separation: Restrict cross-namespace access"],
        "nist_800_53": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-025": {
        "cis_benchmark": [],
        "nist_800_190": ["SC-8 - Transmission Confidentiality and Integrity"],
        "nsa_cisa": ["Section 6 - Network Separation: Encrypt all internal traffic"],
        "nist_800_53": ["SC-8 - Transmission Confidentiality and Integrity", "SC-8(1) - Cryptographic Protection"],
        "fedramp": ["SC-8 [Moderate, High]"],
    },
    "K8S-SEC-026": {
        "cis_benchmark": ["4.2.1 - Ensure that the kubelet service file permissions are set"],
        "nist_800_190": ["SC-7 - Boundary Protection", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict kubelet API access"],
        "nist_800_53": ["SC-7 - Boundary Protection", "AC-3 - Access Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-027": {
        "cis_benchmark": [],
        "nist_800_190": ["SC-7 - Boundary Protection"],
        "nsa_cisa": ["Section 6 - Network Separation: Restrict egress traffic"],
        "nist_800_53": ["SC-7 - Boundary Protection", "SC-7(5) - Deny by Default / Allow by Exception", "AC-4 - Information Flow Enforcement"],
        "fedramp": ["SC-7 [Low, Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-028": {
        "cis_benchmark": [],
        "nist_800_190": ["SC-8 - Transmission Confidentiality and Integrity"],
        "nsa_cisa": ["Section 6 - Network Separation: Ensure service mesh enforcement"],
        "nist_800_53": ["SC-8 - Transmission Confidentiality and Integrity", "SC-7 - Boundary Protection"],
        "fedramp": ["SC-8 [Moderate, High]"],
    },
    "K8S-SEC-029": {
        "cis_benchmark": [],
        "nist_800_190": ["AC-3 - Access Enforcement", "AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict CRD access"],
        "nist_800_53": ["AC-3 - Access Enforcement", "AC-6 - Least Privilege"],
        "fedramp": ["AC-3 [Low, Moderate, High]", "AC-6 [Moderate, High]"],
    },
}

# Offline reference for compliance controls — title, description, and documentation URL
# Used by --verbose reports and MCP tools to provide authoritative context
COMPLIANCE_REFERENCE = {
    # NIST 800-53 Controls
    "AC-3": {
        "framework": "NIST 800-53",
        "title": "Access Enforcement",
        "description": "Enforce approved authorizations for logical access to information and system resources in accordance with applicable access control policies.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-3/",
    },
    "AC-4": {
        "framework": "NIST 800-53",
        "title": "Information Flow Enforcement",
        "description": "Enforce approved authorizations for controlling the flow of information within the system and between connected systems based on information flow control policies.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-4/",
    },
    "AC-6": {
        "framework": "NIST 800-53",
        "title": "Least Privilege",
        "description": "Employ the principle of least privilege, allowing only authorized accesses for users and processes which are necessary to accomplish assigned organizational tasks.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/",
    },
    "AC-6(2)": {
        "framework": "NIST 800-53",
        "title": "Least Privilege: Non-Privileged Access for Nonsecurity Functions",
        "description": "Require that users of system accounts (or roles) with access to security functions or security-relevant information use non-privileged accounts or roles when accessing nonsecurity functions.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-2/",
    },
    "AC-6(9)": {
        "framework": "NIST 800-53",
        "title": "Least Privilege: Log Use of Privileged Functions",
        "description": "Log the execution of privileged functions.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-9/",
    },
    "AC-6(10)": {
        "framework": "NIST 800-53",
        "title": "Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions",
        "description": "Prevent non-privileged users from executing privileged functions.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/ac-6-10/",
    },
    "AU-3": {
        "framework": "NIST 800-53",
        "title": "Content of Audit Records",
        "description": "Ensure that audit records contain information that establishes the type of event, when and where it occurred, the source, the outcome, and the identity of any individuals or subjects associated with the event.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/au/au-3/",
    },
    "AU-12": {
        "framework": "NIST 800-53",
        "title": "Audit Record Generation",
        "description": "Provide audit record generation capability for the event types the system is capable of auditing. Allow designated organizational personnel to select the event types that are to be audited.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/au/au-12/",
    },
    "CM-2": {
        "framework": "NIST 800-53",
        "title": "Baseline Configuration",
        "description": "Develop, document, and maintain a current baseline configuration of the system under configuration control.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-2/",
    },
    "CM-7": {
        "framework": "NIST 800-53",
        "title": "Least Functionality",
        "description": "Configure the system to provide only mission-essential capabilities. Prohibit or restrict the use of functions, ports, protocols, and services as defined by organizational policy.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-7/",
    },
    "CM-7(1)": {
        "framework": "NIST 800-53",
        "title": "Least Functionality: Periodic Review",
        "description": "Review the system periodically to identify unnecessary and/or nonsecure functions, ports, protocols, and services. Disable or remove those deemed unnecessary.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/cm/cm-7/cm-7-1/",
    },
    "CP-2": {
        "framework": "NIST 800-53",
        "title": "Contingency Plan",
        "description": "Develop a contingency plan for the system that identifies essential mission and business functions, provides recovery objectives and restoration priorities, and addresses contingency roles and responsibilities.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/cp/cp-2/",
    },
    "IA-5": {
        "framework": "NIST 800-53",
        "title": "Authenticator Management",
        "description": "Manage system authenticators by verifying the identity of the individual, group, role, service, or device receiving the authenticator as part of the initial authenticator distribution.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ia/ia-5/",
    },
    "IA-5(7)": {
        "framework": "NIST 800-53",
        "title": "Authenticator Management: No Embedded Unencrypted Static Authenticators",
        "description": "Ensure that unencrypted static authenticators are not embedded in applications or other forms of static storage.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/ia/ia-5/ia-5-7/",
    },
    "SA-12": {
        "framework": "NIST 800-53",
        "title": "Supply Chain Protection",
        "description": "Protect against supply chain threats by employing security safeguards as part of a comprehensive, defense-in-breadth information security strategy.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sa/sa-12/",
    },
    "SC-4": {
        "framework": "NIST 800-53",
        "title": "Information in Shared System Resources",
        "description": "Prevent unauthorized and unintended information transfer via shared system resources.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-4/",
    },
    "SC-5": {
        "framework": "NIST 800-53",
        "title": "Denial-of-Service Protection",
        "description": "Protect against or limit the effects of denial-of-service attacks by employing security safeguards.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-5/",
    },
    "SC-6": {
        "framework": "NIST 800-53",
        "title": "Resource Availability",
        "description": "Protect the availability of resources by allocating resources by priority, quota, or combination thereof.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-6/",
    },
    "SC-7": {
        "framework": "NIST 800-53",
        "title": "Boundary Protection",
        "description": "Monitor and control communications at the external managed interfaces to the system and at key internal managed interfaces within the system.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-7/",
    },
    "SC-7(5)": {
        "framework": "NIST 800-53",
        "title": "Boundary Protection: Deny by Default / Allow by Exception",
        "description": "Deny network communications traffic by default and allow network communications traffic by exception.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-7/sc-7-5/",
    },
    "SC-28": {
        "framework": "NIST 800-53",
        "title": "Protection of Information at Rest",
        "description": "Protect the confidentiality and integrity of information at rest.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-28/",
    },
    "SC-28(1)": {
        "framework": "NIST 800-53",
        "title": "Protection of Information at Rest: Cryptographic Protection",
        "description": "Implement cryptographic mechanisms to prevent unauthorized disclosure and modification of information at rest.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-28/sc-28-1/",
    },
    "SC-39": {
        "framework": "NIST 800-53",
        "title": "Process Isolation",
        "description": "Maintain a separate execution domain for each executing system process.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/sc/sc-39/",
    },
    "SI-4": {
        "framework": "NIST 800-53",
        "title": "System Monitoring",
        "description": "Monitor the system to detect attacks and indicators of potential attacks, unauthorized local, network, and remote connections.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/si/si-4/",
    },
    "SI-7": {
        "framework": "NIST 800-53",
        "title": "Software, Firmware, and Information Integrity",
        "description": "Employ integrity verification tools to detect unauthorized changes to software, firmware, and information.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/si/si-7/",
    },
    "SI-7(1)": {
        "framework": "NIST 800-53",
        "title": "Software Integrity: Integrity Checks",
        "description": "Perform an integrity check of software, firmware, and information at startup, at transitional states, or at regular intervals.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/si/si-7/si-7-1/",
    },
    "SI-11": {
        "framework": "NIST 800-53",
        "title": "Error Handling",
        "description": "Generate error messages that provide information necessary for corrective actions without revealing information that could be exploited.",
        "url": "https://csf.tools/reference/nist-sp-800-53/r5/si/si-11/",
    },
    # CIS Kubernetes Benchmark Sections
    "CIS-5.1.2": {
        "framework": "CIS Kubernetes Benchmark",
        "title": "Minimize access to secrets",
        "description": "Restrict access to secrets to only those service accounts and users that require them. Use RBAC policies to limit which subjects can access Secret resources.",
        "url": "https://www.cisecurity.org/benchmark/kubernetes",
    },
    "CIS-5.2.1": {
        "framework": "CIS Kubernetes Benchmark",
        "title": "Minimize the admission of privileged containers",
        "description": "Do not generally permit containers to be run with the privileged flag set to true. Privileged containers have access to all Linux kernel capabilities and devices.",
        "url": "https://www.cisecurity.org/benchmark/kubernetes",
    },
    "CIS-5.3.2": {
        "framework": "CIS Kubernetes Benchmark",
        "title": "Ensure that all namespaces have NetworkPolicies defined",
        "description": "Use network policies to isolate traffic in your cluster network. Running different applications on the same Kubernetes cluster creates a risk of one compromised application attacking a neighboring application.",
        "url": "https://www.cisecurity.org/benchmark/kubernetes",
    },
    "CIS-5.7.1": {
        "framework": "CIS Kubernetes Benchmark",
        "title": "Create administrative boundaries between resources using namespaces",
        "description": "Use namespaces to isolate your Kubernetes objects and to enable the application of RBAC and network policies.",
        "url": "https://www.cisecurity.org/benchmark/kubernetes",
    },
    # FedRAMP Reference
    "FedRAMP": {
        "framework": "FedRAMP",
        "title": "Federal Risk and Authorization Management Program",
        "description": "FedRAMP provides a standardized approach to security authorizations for cloud service offerings. Control baselines (Low, Moderate, High) define the minimum set of NIST 800-53 controls required for authorization at each impact level.",
        "url": "https://www.fedramp.gov/program-basics/",
    },
    "FedRAMP-Moderate": {
        "framework": "FedRAMP",
        "title": "FedRAMP Moderate Baseline",
        "description": "The Moderate baseline applies to cloud systems where the loss of confidentiality, integrity, or availability would have a serious adverse effect on organizational operations, assets, or individuals. Requires 325 controls from NIST 800-53.",
        "url": "https://www.fedramp.gov/baselines/",
    },
    "FedRAMP-High": {
        "framework": "FedRAMP",
        "title": "FedRAMP High Baseline",
        "description": "The High baseline applies to cloud systems where the loss of confidentiality, integrity, or availability would have a severe or catastrophic adverse effect. Requires 421 controls from NIST 800-53.",
        "url": "https://www.fedramp.gov/baselines/",
    },
}


def get_compliance_context(control_id):
    """Look up a compliance control and return its reference info, or None."""
    ref = COMPLIANCE_REFERENCE.get(control_id)
    if ref:
        return ref
    base_id = control_id.split("(")[0] if "(" in control_id else control_id
    return COMPLIANCE_REFERENCE.get(base_id)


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
}


