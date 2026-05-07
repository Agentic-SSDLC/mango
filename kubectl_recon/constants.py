"""Constants, compliance mappings, and configuration defaults."""

import shutil

VERSION = "1.1.0"
DEFAULT_CONFIG_PATH = "~/.kubectl-recon.yaml"
DEFAULT_MODEL = "gemini-2.5-pro"
ENV_API_KEY = "GEMINI_API_KEY"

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

FINDING_DETAILS = {
    "K8S-SEC-001": {
        "title": "Privileged Container",
        "description": "Container runs with privileged: true, granting full access to all host devices and the ability to bypass all Linux security controls. This effectively removes container isolation.",
        "attack": "1. Attacker compromises application running in privileged container\n2. Uses device access to read/write raw disk or load kernel modules\n3. Escapes container to host with full root privileges\n4. Pivots to other containers and nodes via kubelet or container runtime",
        "remediation": "Remove privileged: true from the container securityContext. Use specific Linux capabilities instead of full privileged access. If host device access is truly required, mount only the specific device needed.",
        "yaml_insecure": "securityContext:\n  privileged: true",
        "yaml_secure": 'securityContext:\n  privileged: false\n  allowPrivilegeEscalation: false\n  capabilities:\n    drop: ["ALL"]',
    },
    "K8S-SEC-002": {
        "title": "Host Network Access",
        "description": "Pod uses hostNetwork: true, sharing the node's network namespace. The pod can bind to any port on the host, access all network interfaces, and sniff traffic from other pods on the same node.",
        "attack": "1. Attacker gains shell in pod with hostNetwork\n2. Scans localhost to discover node services (kubelet on 10250, etcd on 2379)\n3. Sniffs network traffic from other pods using tcpdump\n4. Accesses cloud metadata service at 169.254.169.254 for IAM credentials",
        "remediation": "Remove hostNetwork: true. Use Service type LoadBalancer or Ingress/Route for external access. If host port binding is needed, use hostPort on specific containers instead.",
        "yaml_insecure": "spec:\n  hostNetwork: true",
        "yaml_secure": "spec:\n  hostNetwork: false",
    },
    "K8S-SEC-003": {
        "title": "Host PID Namespace Access",
        "description": "Pod uses hostPID: true, allowing it to see and interact with all processes on the host node. This includes processes from other containers and system daemons.",
        "attack": "1. Attacker gains shell in pod with hostPID\n2. Lists all host processes via /proc to find sensitive workloads\n3. Reads environment variables of other containers via /proc/<pid>/environ (credential theft)\n4. Sends signals to kill critical processes (DoS) or injects into process memory",
        "remediation": "Remove hostPID: true. Use dedicated monitoring tools (Prometheus node-exporter with proper RBAC) instead of direct host PID access.",
        "yaml_insecure": "spec:\n  hostPID: true",
        "yaml_secure": "spec:\n  hostPID: false",
    },
    "K8S-SEC-004": {
        "title": "Running as Root",
        "description": "Container runs as root (UID 0), significantly increasing the impact of any container compromise. Root in-container combined with other misconfigurations can enable container escape.",
        "attack": "1. Attacker exploits application vulnerability to get shell as root\n2. Root access enables exploitation of kernel vulnerabilities for container escape\n3. If combined with writable hostPath or capabilities, attacker can modify host files\n4. Setuid binaries can be used for further privilege escalation",
        "remediation": "Set runAsNonRoot: true and specify a non-root runAsUser (e.g., 10000). Ensure the container image is built to run as non-root.",
        "yaml_insecure": "securityContext:\n  runAsUser: 0",
        "yaml_secure": "securityContext:\n  runAsNonRoot: true\n  runAsUser: 10000",
    },
    "K8S-SEC-005": {
        "title": "Privilege Escalation Allowed",
        "description": "Container allows privilege escalation (allowPrivilegeEscalation is true or not set). Processes inside the container can gain more privileges than their parent process via setuid/setgid binaries.",
        "attack": "1. Attacker gains unprivileged shell in container\n2. Finds setuid binary (e.g., su, sudo, or custom binary)\n3. Executes setuid binary to escalate from application user to root\n4. Root in-container enables further exploitation",
        "remediation": "Set allowPrivilegeEscalation: false explicitly in the container securityContext.",
        "yaml_insecure": "securityContext:\n  allowPrivilegeEscalation: true",
        "yaml_secure": "securityContext:\n  allowPrivilegeEscalation: false",
    },
    "K8S-SEC-006": {
        "title": "Sensitive Host Path Mount",
        "description": "Pod mounts a sensitive host filesystem path (such as /, /etc, /var, /proc, or /sys). This breaks container isolation by giving direct read/write access to host files.",
        "attack": "1. Attacker gains shell in container with hostPath mount to /\n2. Reads /etc/shadow for password hashes, /root/.ssh for SSH keys\n3. Writes crontab entry for persistent backdoor on the node\n4. Modifies kubelet config or static pod manifests for cluster-wide persistence",
        "remediation": "Replace hostPath volumes with PersistentVolumes backed by a CSI driver. If host access is unavoidable, mount the minimum required path as readOnly: true.",
        "yaml_insecure": "volumes:\n- name: host-root\n  hostPath:\n    path: /",
        "yaml_secure": "volumes:\n- name: data\n  persistentVolumeClaim:\n    claimName: app-data",
    },
    "K8S-SEC-007": {
        "title": "Latest or Untagged Image",
        "description": "Container uses an image with the :latest tag or no tag at all. This makes deployments unpredictable and irreproducible — the same manifest may deploy different code at different times.",
        "attack": "1. Attacker compromises the container registry or the image's build pipeline\n2. Pushes malicious image with the same :latest tag\n3. Next pod restart pulls the backdoored image automatically\n4. Attacker gains code execution in the cluster without touching Kubernetes",
        "remediation": "Pin all images by immutable SHA256 digest. Use an admission controller to enforce digest pinning.",
        "yaml_insecure": "image: nginx:latest",
        "yaml_secure": "image: nginx@sha256:abc123def456...",
    },
    "K8S-SEC-008": {
        "title": "No Resource Limits",
        "description": "Container has no CPU or memory limits set. A compromised or misbehaving container can consume all node resources, causing denial of service to other workloads.",
        "attack": "1. Attacker gains shell in container without resource limits\n2. Launches crypto-mining or fork bomb to consume all CPU/memory\n3. Other pods on the node are starved and crash or become unresponsive\n4. Node may become NotReady, triggering cascading failures",
        "remediation": "Set both resource requests and limits for CPU and memory on all containers.",
        "yaml_insecure": "containers:\n- name: app\n  image: myapp",
        "yaml_secure": "containers:\n- name: app\n  image: myapp\n  resources:\n    requests:\n      cpu: 100m\n      memory: 128Mi\n    limits:\n      cpu: 500m\n      memory: 512Mi",
    },
    "K8S-SEC-009": {
        "title": "Secret in Environment Variable",
        "description": "Sensitive data (passwords, API tokens, private keys) is set directly as a plain-text environment variable in the pod spec. Environment variables are visible in pod definitions, process listings, logs, and crash dumps.",
        "attack": "1. Attacker with pod read permissions runs: oc get pod <name> -o yaml\n2. All environment variables including secrets are visible in plaintext\n3. Or: attacker compromises the container and runs 'env' to list all secrets\n4. Stolen credentials enable lateral movement to databases, APIs, or cloud services",
        "remediation": "Store secrets in Kubernetes Secret objects and mount them as files, not environment variables. Rotate any secrets that were previously exposed as env vars.",
        "yaml_insecure": 'env:\n- name: DB_PASSWORD\n  value: "supersecret123"',
        "yaml_secure": "env:\n- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n      name: db-credentials\n      key: password",
    },
    "K8S-SEC-010": {
        "title": "Secret Exposure in Logs",
        "description": "Pod logs contain patterns matching sensitive data — API keys, passwords, private keys, or tokens. Log data is often stored long-term, forwarded to centralized logging, and accessible to operators without the same access controls as secrets.",
        "attack": "1. Attacker gains access to log aggregation system (Elasticsearch, Splunk, CloudWatch)\n2. Searches logs for credential patterns (AKIA, password=, Bearer, BEGIN PRIVATE KEY)\n3. Extracts valid credentials from log entries\n4. Uses stolen credentials to access databases, cloud APIs, or external services",
        "remediation": "Sanitize application logging to redact sensitive values. Use structured logging with explicit allow-lists for logged fields. Review and rotate any credentials found in existing logs.",
    },
    "K8S-SEC-011": {
        "title": "Missing Network Policy",
        "description": "No NetworkPolicies exist in this namespace. By default, all pod-to-pod traffic is unrestricted — any pod can communicate with any other pod across all namespaces.",
        "attack": "1. Attacker compromises any pod in the namespace\n2. Scans internal network freely — discovers databases, caches, APIs in other namespaces\n3. Connects to discovered services (e.g., redis://redis.other-ns.svc:6379)\n4. Moves laterally without any network-level restriction",
        "remediation": "Create a default-deny NetworkPolicy, then add explicit allow rules for required traffic flows.",
        "yaml_secure": "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-all\nspec:\n  podSelector: {}\n  policyTypes:\n  - Ingress\n  - Egress",
    },
    "K8S-SEC-012": {
        "title": "Permissive Security Context Constraint",
        "description": "Pod is running under a permissive OpenShift SCC (such as privileged, anyuid, or hostnetwork). These SCCs relax security constraints that would otherwise prevent dangerous configurations.",
        "attack": "1. Pod runs under 'privileged' SCC granting full host access\n2. Attacker exploits application vulnerability to get shell\n3. SCC allows hostPath mounts, host networking, and privilege escalation\n4. Attacker escapes container using the elevated privileges the SCC permits",
        "remediation": "Use the most restrictive SCC possible. For most workloads, 'restricted' or 'nonroot' SCC is sufficient. Create a custom SCC if specific capabilities are needed.",
    },
    "K8S-SEC-013": {
        "title": "Weak Pod Security Admission",
        "description": "Namespace has no Pod Security Admission (PSA) enforce label, or enforce is set to 'privileged'. PSA is the built-in Kubernetes mechanism for enforcing pod security standards.",
        "attack": "1. Without PSA enforcement, any user with pod-create permissions can deploy privileged containers\n2. Attacker creates a privileged pod with hostPath mount to /\n3. No admission controller blocks the request\n4. Attacker uses the privileged pod to escape to the host",
        "remediation": "Set the PSA enforce label to 'restricted' (strongest) or 'baseline' (minimum). Apply to the namespace metadata labels.",
        "yaml_secure": "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: my-namespace\n  labels:\n    pod-security.kubernetes.io/enforce: restricted\n    pod-security.kubernetes.io/warn: restricted",
    },
    "K8S-SEC-014": {
        "title": "Insecure Image Pull Policy",
        "description": "Container uses imagePullPolicy: Never or imagePullPolicy: IfNotPresent with a mutable tag. The cluster may run stale or tampered images that differ from the registry version.",
        "attack": "1. Attacker gains access to a node (e.g., via container escape on another pod)\n2. Replaces the cached image on the node with a backdoored version\n3. When the pod restarts, it uses the local tampered image (pullPolicy: Never/IfNotPresent)\n4. Attacker gains code execution without modifying the registry",
        "remediation": "Set imagePullPolicy: Always and pin images by digest. For air-gapped environments, use a trusted internal registry with image verification.",
        "yaml_insecure": "imagePullPolicy: Never",
        "yaml_secure": "imagePullPolicy: Always\nimage: myapp@sha256:abc123...",
    },
    "K8S-SEC-015": {
        "title": "Overpermissioned Operator Service Account",
        "description": "The operator's service account has permissions that exceed what is required for its function. Excessive permissions increase the blast radius if the operator is compromised.",
        "attack": "1. Attacker exploits vulnerability in operator code (dependency CVE, insecure webhook)\n2. Uses the operator SA token to access the Kubernetes API with elevated privileges\n3. Reads secrets across namespaces, modifies RBAC, or creates privileged workloads\n4. Compromise of one operator leads to cluster-wide access",
        "remediation": "Audit the operator's actual API usage and reduce RBAC to minimum required permissions. Remove wildcard verbs and resources. Use namespace-scoped Roles instead of ClusterRoles where possible.",
    },
    "K8S-SEC-016": {
        "title": "Operator RBAC Manipulation",
        "description": "The operator's service account can create or modify RBAC resources (Roles, ClusterRoles, RoleBindings, ClusterRoleBindings). This allows the operator — or an attacker who compromises it — to grant itself additional permissions.",
        "attack": "1. Attacker compromises operator pod\n2. Uses SA token to create a new ClusterRoleBinding granting cluster-admin to the compromised SA\n3. Now has full cluster admin access\n4. Creates backdoor SAs and bindings for persistent access",
        "remediation": "Remove create/update/patch verbs on RBAC resources from the operator's role. If RBAC management is required, scope it to specific resource names rather than wildcards.",
    },
    "K8S-SEC-017": {
        "title": "Cluster-Scoped CRD",
        "description": "The operator manages a cluster-scoped CRD. Changes to cluster-scoped resources affect all namespaces, increasing the blast radius of the operator.",
        "attack": "1. Cluster-scoped CRD means the operator watches resources across all namespaces\n2. Attacker creates a malicious CR in any namespace they have access to\n3. Operator processes the CR with its elevated SA, potentially in a privileged context\n4. Operator actions affect cluster-wide state rather than being contained to one namespace",
        "remediation": "Use namespace-scoped CRDs unless cluster-wide scope is strictly required. Add validation webhooks to restrict which namespaces can create CRs.",
    },
    "K8S-SEC-018": {
        "title": "Operator RBAC Drift",
        "description": "The operator's actual RBAC permissions differ from what is declared in its ClusterServiceVersion (CSV). Undeclared permissions may indicate privilege creep or manual misconfiguration.",
        "attack": "1. Operator has permissions not declared in its CSV manifest\n2. These undeclared permissions bypass OLM audit trail\n3. Security reviews that only check the CSV will miss the actual access level\n4. If compromised, the operator has more access than expected",
        "remediation": "Reconcile actual RBAC with CSV declarations. Remove any undeclared permissions or update the CSV to accurately reflect required access.",
    },
    "K8S-SEC-019": {
        "title": "Automatic Install Plan Approval",
        "description": "The operator subscription uses installPlanApproval: Automatic, meaning new operator versions are deployed without human review. This creates a supply chain risk — a compromised update is automatically deployed.",
        "attack": "1. Attacker compromises the operator's catalog source or build pipeline\n2. Publishes a malicious operator update\n3. OLM automatically approves and deploys the update (no human review)\n4. Backdoored operator runs with full SA permissions in the cluster",
        "remediation": "Set installPlanApproval: Manual in the Subscription spec. Review each InstallPlan before approving.",
        "yaml_insecure": "spec:\n  installPlanApproval: Automatic",
        "yaml_secure": "spec:\n  installPlanApproval: Manual",
    },
    "K8S-SEC-020": {
        "title": "Metadata Service Accessible",
        "description": "Pods can reach the cloud metadata service at 169.254.169.254. On AWS, GCP, and Azure, this service exposes temporary IAM credentials, instance identity, and configuration data.",
        "attack": "1. Attacker gains shell in any pod\n2. Curls http://169.254.169.254/latest/meta-data/iam/security-credentials/\n3. Retrieves temporary IAM credentials with the node's role permissions\n4. Uses cloud credentials to access S3 buckets, EC2 instances, or other cloud services",
        "remediation": "Block metadata access using NetworkPolicies with egress deny rules for 169.254.169.254. On AWS, enable IMDSv2 with hop limit 1. On GKE, use Workload Identity.",
    },
    "K8S-SEC-021": {
        "title": "Weak Internal TLS",
        "description": "Internal service communication uses TLS with certificate validation errors (expired, self-signed, or wrong CN). This makes services vulnerable to man-in-the-middle attacks within the cluster.",
        "attack": "1. Attacker compromises a pod with hostNetwork or in the same namespace\n2. Performs ARP spoofing or DNS hijacking to intercept internal traffic\n3. Presents own certificate — client accepts due to weak TLS validation\n4. Intercepts and modifies traffic between services (credential theft, data manipulation)",
        "remediation": "Use a service mesh (Istio, Linkerd) for automatic mTLS, or deploy cert-manager to manage internal certificates. Ensure all services validate TLS certificates.",
    },
    "K8S-SEC-022": {
        "title": "Network Policy Bypass",
        "description": "Network segmentation can be bypassed due to missing default-deny policies or overly broad allow rules. Existing NetworkPolicies do not cover all pods.",
        "attack": "1. Attacker compromises a pod not covered by any NetworkPolicy\n2. Unrestricted pod can reach any service in the cluster\n3. Attacker accesses databases, caches, and APIs in other namespaces\n4. Network-based monitoring and alerting does not detect the lateral movement",
        "remediation": "Implement a default-deny policy for all namespaces. Ensure every pod is matched by at least one NetworkPolicy rule.",
    },
    "K8S-SEC-023": {
        "title": "Excessive Service Account Permissions",
        "description": "A service account has been granted permissions beyond what is needed — such as cluster-wide secret read access, pod exec, or workload management across namespaces.",
        "attack": "1. Attacker compromises a pod running with the overpermissioned SA\n2. Uses SA token to list and read secrets across the cluster\n3. Extracts database passwords, API keys, and TLS certificates\n4. Uses stolen credentials for lateral movement and data exfiltration",
        "remediation": "Apply least-privilege RBAC. Scope permissions to specific namespaces using Roles instead of ClusterRoles. Remove unused service accounts.",
    },
    "K8S-SEC-024": {
        "title": "Cross-Namespace Access",
        "description": "Pods can access services in other namespaces without restriction. This indicates missing network segmentation between tenant or application boundaries.",
        "attack": "1. Attacker compromises pod in namespace A\n2. Discovers services in namespace B via DNS (svc.namespace-b.svc.cluster.local)\n3. Connects to services in namespace B — databases, internal APIs\n4. Crosses namespace boundary without triggering any security control",
        "remediation": "Implement NetworkPolicies that restrict egress to only required cross-namespace services. Use namespace labels for policy targeting.",
    },
    "K8S-SEC-025": {
        "title": "Plaintext Internal Service",
        "description": "Internal service communicates over plaintext HTTP (port 80, 8080, etc.) without TLS encryption. Traffic can be intercepted by any pod with network access.",
        "attack": "1. Attacker gains shell in any pod in the same network segment\n2. Sniffs traffic to the plaintext service using tcpdump or similar\n3. Captures authentication tokens, session cookies, or API keys in transit\n4. Replays captured credentials to impersonate legitimate clients",
        "remediation": "Enable TLS for all internal services. Use a service mesh for automatic mTLS or configure TLS termination at the service level.",
    },
    "K8S-SEC-026": {
        "title": "Kubelet API Accessible",
        "description": "The kubelet API (port 10250 or read-only port 10255) is accessible from pods. The kubelet API allows listing pods on the node and executing commands in any container.",
        "attack": "1. Attacker gains shell in any pod\n2. Discovers node IP and probes kubelet API at https://<node-ip>:10250/pods\n3. Lists all pods running on the node\n4. Uses kubelet exec endpoint to run commands in any container on that node — including privileged system pods",
        "remediation": "Configure kubelet with --anonymous-auth=false and --authorization-mode=Webhook. Block access to ports 10250 and 10255 using NetworkPolicies.",
    },
    "K8S-SEC-027": {
        "title": "Unrestricted Egress",
        "description": "Pods have unrestricted outbound internet access. A compromised pod can exfiltrate data, download additional tools, or communicate with command-and-control servers.",
        "attack": "1. Attacker compromises pod\n2. Downloads additional attack tools from the internet (nmap, metasploit)\n3. Exfiltrates stolen secrets and data to attacker-controlled server\n4. Establishes reverse shell or C2 channel for persistent access",
        "remediation": "Implement egress NetworkPolicies. Allow only required outbound destinations (DNS, specific API endpoints). Block direct internet access for workloads that don't need it.",
    },
    "K8S-SEC-028": {
        "title": "Sidecar/Proxy Bypass",
        "description": "Application traffic may bypass service mesh sidecar proxies via direct pod IP access, undermining mTLS, authorization policies, and observability.",
        "attack": "1. Attacker discovers pod IP addresses via DNS or API\n2. Connects directly to pod IP:port, bypassing the Envoy/Istio sidecar\n3. Traffic is not encrypted by mTLS and not subject to authorization policies\n4. Attack is invisible to service mesh telemetry and audit logs",
        "remediation": "Configure the service mesh to redirect all traffic through the sidecar proxy. Use NetworkPolicies to block direct pod-to-pod traffic that bypasses the mesh.",
    },
    "K8S-SEC-029": {
        "title": "Operator CRD Exposure",
        "description": "Custom Resources managed by the operator may expose sensitive configuration or enable privilege escalation if users with CR create permissions can influence operator behavior.",
        "attack": "1. User with CR create permissions crafts a malicious Custom Resource\n2. Operator processes the CR using its elevated service account\n3. The CR spec causes the operator to create privileged workloads or expose secrets\n4. Low-privilege user achieves privilege escalation through the operator",
        "remediation": "Add validating admission webhooks to restrict CR field values. Ensure the operator validates CR specs before acting on them. Limit who can create/modify CRs via RBAC.",
    },
    "K8S-SEC-030": {
        "title": "Service Account Secret Access",
        "description": "Service account has permissions to read secrets cluster-wide or across sensitive namespaces. Secret read access is one of the most dangerous permissions — it provides access to all credentials stored as Kubernetes secrets.",
        "attack": "1. Attacker compromises pod with SA that can read secrets\n2. Lists all secrets: oc get secrets -A -o yaml\n3. Extracts database passwords, TLS private keys, cloud credentials, and API tokens\n4. Uses extracted credentials to compromise external systems and pivot beyond the cluster",
        "remediation": "Remove cluster-wide secret read permissions. If secret access is required, scope it to specific secret names using resourceNames in the RBAC rule.",
    },
    "K8S-SEC-031": {
        "title": "Cluster-Admin Binding",
        "description": "A service account is bound to the cluster-admin ClusterRole, granting unrestricted access to all resources in all namespaces. This is the highest privilege level in Kubernetes.",
        "attack": "1. Attacker compromises any pod using this service account\n2. Full cluster-admin access — can read all secrets, create pods, modify RBAC\n3. Creates backdoor admin accounts and persistent access mechanisms\n4. Complete cluster compromise from a single pod",
        "remediation": "Remove the cluster-admin ClusterRoleBinding. Create a custom ClusterRole with only the specific permissions required. No workload service account should ever need cluster-admin.",
    },
    "K8S-SEC-032": {
        "title": "Wildcard RBAC Role",
        "description": "A ClusterRole or Role uses wildcard (*) for resources and/or verbs, granting access to all current and future API resources with all possible operations.",
        "attack": "1. Wildcard role grants access to resources that may be added in the future\n2. Attacker compromises SA bound to this role\n3. New CRDs or API resources are automatically accessible without RBAC update\n4. Security reviews cannot enumerate the actual access surface of a wildcard role",
        "remediation": "Replace wildcard permissions with explicit lists of resources and verbs. Audit which resources the service account actually uses (via audit logs) and restrict to those.",
        "yaml_insecure": 'rules:\n- apiGroups: ["*"]\n  resources: ["*"]\n  verbs: ["*"]',
        "yaml_secure": 'rules:\n- apiGroups: [""]\n  resources: ["pods", "services"]\n  verbs: ["get", "list", "watch"]',
    },
    "K8S-SEC-033": {
        "title": "RBAC Escalation Permissions",
        "description": "Service account has bind, escalate, or impersonate verbs on RBAC resources. These verbs allow a subject to grant itself or others permissions beyond what it currently has — the RBAC equivalent of privilege escalation.",
        "attack": "1. Attacker compromises SA with 'escalate' verb on ClusterRoles\n2. Modifies an existing ClusterRole to add wildcard permissions\n3. Or uses 'bind' to create a ClusterRoleBinding granting cluster-admin to any SA\n4. Achieves full cluster admin access through RBAC self-escalation",
        "remediation": "Remove bind, escalate, and impersonate verbs from service account roles unless absolutely required. These verbs should only be held by cluster administrators.",
    },
    "K8S-SEC-999": {
        "title": "Unclassified Finding",
        "description": "This finding does not match a known rule pattern. Review the finding message for details.",
        "attack": "Review the specific finding message to assess the security impact.",
        "remediation": "Investigate the finding and apply appropriate remediation based on the specific issue described.",
    },
}

# Compliance framework mapping for each SARIF rule
COMPLIANCE_MAP = {
    "K8S-SEC-001": {
        "cis_benchmark": ["5.2.1 - Minimize the admission of privileged containers"],
        "nist_800_190": ["CM-7 - Least Functionality", "SC-39 - Process Isolation"],
        "nsa_cisa": ["Section 3 - Pod Security: Containers should not run as privileged"],
        "nist_800_53": [
            "AC-6(9) - Least Privilege: Log Use of Privileged Functions",
            "AC-6(10) - Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions",
            "CM-7(1) - Least Functionality: Periodic Review",
        ],
        "fedramp": ["AC-6(9) [Moderate, High]", "AC-6(10) [Moderate, High]", "CM-7(1) [Moderate, High]"],
    },
    "K8S-SEC-002": {
        "cis_benchmark": ["5.2.4 - Minimize the admission of containers with hostNetwork"],
        "nist_800_190": ["SC-7 - Boundary Protection", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict host network namespace sharing"],
        "nist_800_53": [
            "SC-7 - Boundary Protection",
            "SC-7(5) - Deny by Default / Allow by Exception",
            "AC-4 - Information Flow Enforcement",
        ],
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
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(2) - Non-Privileged Access for Nonsecurity Functions",
            "CM-7(1) - Least Functionality: Periodic Review",
        ],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(2) [Moderate, High]"],
    },
    "K8S-SEC-005": {
        "cis_benchmark": ["5.2.5 - Minimize the admission of containers with allowPrivilegeEscalation"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 3 - Pod Security: Prevent privilege escalation"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(10) - Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions",
        ],
        "fedramp": ["AC-6 [Moderate, High]", "AC-6(10) [Moderate, High]"],
    },
    "K8S-SEC-006": {
        "cis_benchmark": ["5.2.13 - Minimize the admission of containers with host path volumes"],
        "nist_800_190": ["SC-4 - Information in Shared System Resources", "SC-39 - Process Isolation"],
        "nsa_cisa": ["Section 3 - Pod Security: Restrict hostPath volume mounts"],
        "nist_800_53": [
            "SC-4 - Information in Shared System Resources",
            "SC-28 - Protection of Information at Rest",
            "AC-3 - Access Enforcement",
        ],
        "fedramp": ["SC-4 [Moderate, High]", "SC-28 [Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-007": {
        "cis_benchmark": ["5.5.1 - Configure Image Provenance using ImagePolicyWebhook"],
        "nist_800_190": ["SI-7 - Software Integrity", "CM-2 - Baseline Configuration"],
        "nsa_cisa": ["Section 4 - Image Security: Use image digests instead of tags"],
        "nist_800_53": [
            "SI-7 - Software, Firmware, and Information Integrity",
            "SI-7(1) - Integrity Checks",
            "SA-12 - Supply Chain Protection",
            "CM-2 - Baseline Configuration",
        ],
        "fedramp": ["SI-7 [Moderate, High]", "SI-7(1) [Moderate, High]", "CM-2 [Low, Moderate, High]"],
    },
    "K8S-SEC-008": {
        "cis_benchmark": ["5.4.1 - Ensure resource requests and limits are set"],
        "nist_800_190": ["SC-6 - Resource Availability", "AU-4 - Audit Log Storage Capacity"],
        "nsa_cisa": ["Section 3 - Pod Security: Set resource requests and limits"],
        "nist_800_53": [
            "SC-6 - Resource Availability",
            "SC-5 - Denial-of-Service Protection",
            "CP-2 - Contingency Plan",
        ],
        "fedramp": ["SC-5 [Low, Moderate, High]", "SC-6 [High]"],
    },
    "K8S-SEC-009": {
        "cis_benchmark": ["5.4.1 - Prefer using secrets as files over environment variables"],
        "nist_800_190": ["SC-28 - Protection of Information at Rest", "IA-5 - Authenticator Management"],
        "nsa_cisa": ["Section 5 - Secrets Management: Mount secrets as volumes, not env vars"],
        "nist_800_53": [
            "SC-28 - Protection of Information at Rest",
            "SC-28(1) - Cryptographic Protection",
            "IA-5 - Authenticator Management",
            "IA-5(7) - No Embedded Unencrypted Static Authenticators",
        ],
        "fedramp": ["SC-28 [Moderate, High]", "IA-5 [Low, Moderate, High]", "IA-5(7) [Moderate, High]"],
    },
    "K8S-SEC-010": {
        "cis_benchmark": ["5.1.2 - Minimize access to secrets"],
        "nist_800_190": ["AU-3 - Content of Audit Records", "SI-4 - System Monitoring"],
        "nsa_cisa": ["Section 5 - Secrets Management: Prevent secret leakage in logs"],
        "nist_800_53": [
            "AU-3 - Content of Audit Records",
            "AU-12 - Audit Record Generation",
            "SI-4 - System Monitoring",
            "SI-11 - Error Handling",
        ],
        "fedramp": ["AU-3 [Low, Moderate, High]", "AU-12 [Low, Moderate, High]", "SI-4 [Low, Moderate, High]"],
    },
    "K8S-SEC-011": {
        "cis_benchmark": ["5.3.2 - Ensure NetworkPolicy is configured for all namespaces"],
        "nist_800_190": ["SC-7 - Boundary Protection", "AC-4 - Information Flow Enforcement"],
        "nsa_cisa": ["Section 6 - Network Separation: Use NetworkPolicies to restrict traffic"],
        "nist_800_53": [
            "SC-7 - Boundary Protection",
            "SC-7(5) - Deny by Default / Allow by Exception",
            "AC-4 - Information Flow Enforcement",
        ],
        "fedramp": ["SC-7 [Low, Moderate, High]", "SC-7(5) [Moderate, High]", "AC-4 [Moderate, High]"],
    },
    "K8S-SEC-012": {
        "cis_benchmark": [],
        "nist_800_190": ["AC-6 - Least Privilege", "CM-7 - Least Functionality"],
        "nsa_cisa": ["Section 3 - Pod Security: Use restricted SCCs where possible"],
        "openshift": ["Use restricted or restricted-v2 SCC; avoid privileged, anyuid, hostaccess"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(9) - Least Privilege: Log Use of Privileged Functions",
            "CM-7 - Least Functionality",
        ],
        "fedramp": ["AC-6 [Moderate, High]", "CM-7 [Low, Moderate, High]"],
    },
    "K8S-SEC-013": {
        "cis_benchmark": ["5.7.1 - Create administrative boundaries using namespaces"],
        "nist_800_190": ["CM-6 - Configuration Settings", "AC-3 - Access Enforcement"],
        "nsa_cisa": ["Section 3 - Pod Security: Enforce Pod Security Standards at namespace level"],
        "nist_800_53": [
            "CM-6 - Configuration Settings",
            "CM-6(1) - Automated Management, Application, and Verification",
            "AC-3 - Access Enforcement",
        ],
        "fedramp": ["CM-6 [Low, Moderate, High]", "AC-3 [Low, Moderate, High]"],
    },
    "K8S-SEC-014": {
        "cis_benchmark": ["5.5.1 - Configure Image Provenance using ImagePolicyWebhook"],
        "nist_800_190": ["SI-7 - Software Integrity", "CM-3 - Configuration Change Control"],
        "nsa_cisa": ["Section 4 - Image Security: Ensure images are pulled from trusted sources"],
        "nist_800_53": [
            "SI-7 - Software, Firmware, and Information Integrity",
            "SI-7(1) - Integrity Checks",
            "CM-3 - Configuration Change Control",
        ],
        "fedramp": ["SI-7 [Moderate, High]", "SI-7(1) [Moderate, High]", "CM-3 [Moderate, High]"],
    },
    "K8S-SEC-015": {
        "cis_benchmark": ["5.1.1 - Ensure that the cluster-admin role is only used where required"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict access to sensitive resources"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions",
        ],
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
        "nist_800_53": [
            "CM-3 - Configuration Change Control",
            "SA-10 - Developer Configuration Management",
            "AU-6 - Audit Record Review",
        ],
        "fedramp": ["CM-3 [Moderate, High]", "AU-6 [Low, Moderate, High]"],
        "openshift": ["Compare CSV-declared permissions against actual ClusterRole/Role bindings"],
    },
    "K8S-SEC-019": {
        "cis_benchmark": [],
        "nist_800_190": ["SI-7 - Software Integrity", "SA-12 - Supply Chain Protection"],
        "nsa_cisa": ["Section 4 - Image Security: Verify operator supply chain"],
        "nist_800_53": [
            "SI-7 - Software, Firmware, and Information Integrity",
            "SA-12 - Supply Chain Protection",
            "CM-3 - Configuration Change Control",
        ],
        "fedramp": ["SI-7 [Moderate, High]", "CM-3 [Moderate, High]"],
        "openshift": ["Set InstallPlan approval to Manual for production operators"],
    },
    "K8S-SEC-030": {
        "cis_benchmark": ["5.1.1 - Ensure that the cluster-admin role is only used where required"],
        "nist_800_190": ["AC-6 - Least Privilege"],
        "nsa_cisa": ["Section 2 - RBAC: Restrict service account permissions"],
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions",
        ],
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
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-3 - Access Enforcement",
            "AC-6(2) - Non-Privileged Access for Nonsecurity Functions",
        ],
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
        "nist_800_53": [
            "SC-8 - Transmission Confidentiality and Integrity",
            "SC-8(1) - Cryptographic Protection",
            "SC-23 - Session Authenticity",
        ],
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
        "nist_800_53": [
            "AC-6 - Least Privilege",
            "AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions",
        ],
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
        "nist_800_53": [
            "SC-7 - Boundary Protection",
            "SC-7(5) - Deny by Default / Allow by Exception",
            "AC-4 - Information Flow Enforcement",
        ],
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
