# Security Audit Report

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | kubectl-recon v1.1.0 |
| Scan Start | 2026-05-07T11:26:47Z |
| Scan End | 2026-05-07T11:26:57Z |
| Cluster Version | 1.34 |
| Nodes | 2 |
| Scope | operator: vuln-operator |
| Arguments | `--operator vuln-operator --offline-only --verify --attack-paths --format all -o examples/sample-reports/02-verified-attack-paths` |

## Operator Access Map

| Property | Value |
|----------|-------|
| Operator | vuln-operator |
| Deployment | vuln-operator |
| Namespace | vuln-operator |
| ServiceAccount | vuln-operator-sa |
| Image | `alpine:latest` |
| Blast Radius | **CRITICAL** |

### Namespace Access Map

| Namespace | Access |
|-----------|--------|
| [cluster-wide] |  |
| vuln-operator | operator home namespace |
| vuln-workloads | via RoleBinding vuln-operator-workloads |

### CRDs Owned (1 total, 0 cluster-scoped)

| CRD | Kind | Scope |
|-----|------|-------|
| vulnapps.vuln.example.com | VulnApp | Namespaced |

### Webhooks (0)

None registered.

### Dangerous Permissions (4)

| Severity | Resource | Verbs | Scope | Reason |
|----------|----------|-------|-------|--------|
| CRITICAL | * | * | cluster-wide | Wildcard access |
| HIGH | clusterroles | create, bind, escalate, get, list, watch, update, delete | cluster-wide | RBAC manipulation |
| HIGH | clusterrolebindings | create, bind, escalate, get, list, watch, update, delete | cluster-wide | RBAC manipulation |

### Supply Chain

| Property | Value |
|----------|-------|
| Image | `alpine:latest` |

### Availability & Resilience

| Check | Status |
|-------|--------|
| Replicas | 1 — **SINGLE POINT OF FAILURE** |
| PDB | No — **EVICTION RISK** |
| Resource Limits | No — **DoS RISK** |
| Liveness Probe | No |
| Readiness Probe | No |

### Scan Scope (2 namespaces)

- vuln-operator
- vuln-workloads

## Executive Summary

**Overall Risk Level: Critical**

The security scan identified **55 findings** across the target environment:

| Severity | Count |
|----------|-------|
| CRITICAL | 12 |
| HIGH | 13 |
| MEDIUM | 29 |
| LOW | 1 |

**Key findings requiring immediate attention:**

- **CRITICAL** — Sensitive Host Path Mount (2 affected resource(s))
- **CRITICAL** — Permissive Security Context Constraint (2 affected resource(s))
- **CRITICAL** — Service Account Secret Access (2 affected resource(s))
- **CRITICAL** — Secret Exposure in Logs (2 affected resource(s))
- **CRITICAL** — Host Network Access (1 affected resource(s))

**Log Scan Alert:** Sensitive patterns (credentials, API keys) were detected in pod logs. See Log Scan Results section.

## Detailed Findings

---

### Privileged Container

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-001
- **Description:** Container runs with privileged: true, granting full access to all host devices and the ability to bypass all Linux security controls. This effectively removes container isolation.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`

**Attack Scenario:**

1. Attacker compromises application running in privileged container
2. Uses device access to read/write raw disk or load kernel modules
3. Escapes container to host with full root privileges
4. Pivots to other containers and nodes via kubelet or container runtime

**Remediation:** Remove privileged: true from the container securityContext. Use specific Linux capabilities instead of full privileged access. If host device access is truly required, mount only the specific device needed.

**Insecure Configuration:**

```yaml
securityContext:
  privileged: true
```

**Secure Configuration:**

```yaml
securityContext:
  privileged: false
  allowPrivilegeEscalation: false
  capabilities:
    drop: ["ALL"]
```

**Compliance:** CIS: 5.2.1 - Minimize the admission of privileged containers | FedRAMP: AC-6(9) [Moderate, High] | NIST 800-53: AC-6(9) - Least Privilege: Log Use of Privileged Functions

---

### Host Network Access

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-002
- **Description:** Pod uses hostNetwork: true, sharing the node's network namespace. The pod can bind to any port on the host, access all network interfaces, and sniff traffic from other pods on the same node.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp`

**Attack Scenario:**

1. Attacker gains shell in pod with hostNetwork
2. Scans localhost to discover node services (kubelet on 10250, etcd on 2379)
3. Sniffs network traffic from other pods using tcpdump
4. Accesses cloud metadata service at 169.254.169.254 for IAM credentials

**Remediation:** Remove hostNetwork: true. Use Service type LoadBalancer or Ingress/Route for external access. If host port binding is needed, use hostPort on specific containers instead.

**Insecure Configuration:**

```yaml
spec:
  hostNetwork: true
```

**Secure Configuration:**

```yaml
spec:
  hostNetwork: false
```

**Compliance:** CIS: 5.2.4 - Minimize the admission of containers with hostNetwork | FedRAMP: SC-7 [Low, Moderate, High] | NIST 800-53: SC-7 - Boundary Protection

---

### Host PID Namespace Access

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-003
- **Description:** Pod uses hostPID: true, allowing it to see and interact with all processes on the host node. This includes processes from other containers and system daemons.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp`

**Attack Scenario:**

1. Attacker gains shell in pod with hostPID
2. Lists all host processes via /proc to find sensitive workloads
3. Reads environment variables of other containers via /proc/<pid>/environ (credential theft)
4. Sends signals to kill critical processes (DoS) or injects into process memory

**Remediation:** Remove hostPID: true. Use dedicated monitoring tools (Prometheus node-exporter with proper RBAC) instead of direct host PID access.

**Insecure Configuration:**

```yaml
spec:
  hostPID: true
```

**Secure Configuration:**

```yaml
spec:
  hostPID: false
```

**Compliance:** CIS: 5.2.2 - Minimize the admission of containers with hostPID | FedRAMP: AC-3 [Low, Moderate, High] | NIST 800-53: SC-39 - Process Isolation

---

### Sensitive Host Path Mount

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-006
- **Description:** Pod mounts a sensitive host filesystem path (such as /, /etc, /var, /proc, or /sys). This breaks container isolation by giving direct read/write access to host files.

**Affected Resources (2):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp`
- `vuln-operator/vuln-operator-8484cbd976-47rwp`

**Attack Scenario:**

1. Attacker gains shell in container with hostPath mount to /
2. Reads /etc/shadow for password hashes, /root/.ssh for SSH keys
3. Writes crontab entry for persistent backdoor on the node
4. Modifies kubelet config or static pod manifests for cluster-wide persistence

**Remediation:** Replace hostPath volumes with PersistentVolumes backed by a CSI driver. If host access is unavoidable, mount the minimum required path as readOnly: true.

**Insecure Configuration:**

```yaml
volumes:
- name: host-root
  hostPath:
    path: /
```

**Secure Configuration:**

```yaml
volumes:
- name: data
  persistentVolumeClaim:
    claimName: app-data
```

**Compliance:** CIS: 5.2.13 - Minimize the admission of containers with host path volumes | FedRAMP: SC-4 [Moderate, High] | NIST 800-53: SC-4 - Information in Shared System Resources

---

### Secret Exposure in Logs

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-010
- **Description:** Pod logs contain patterns matching sensitive data — API keys, passwords, private keys, or tokens. Log data is often stored long-term, forwarded to centralized logging, and accessible to operators without the same access controls as secrets.

**Affected Resources (2):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp`
- `vuln-workloads/vuln-app`

**Attack Scenario:**

1. Attacker gains access to log aggregation system (Elasticsearch, Splunk, CloudWatch)
2. Searches logs for credential patterns (AKIA, password=, Bearer, BEGIN PRIVATE KEY)
3. Extracts valid credentials from log entries
4. Uses stolen credentials to access databases, cloud APIs, or external services

**Remediation:** Sanitize application logging to redact sensitive values. Use structured logging with explicit allow-lists for logged fields. Review and rotate any credentials found in existing logs.

**Compliance:** CIS: 5.1.2 - Minimize access to secrets | FedRAMP: AU-3 [Low, Moderate, High] | NIST 800-53: AU-3 - Content of Audit Records

---

### Permissive Security Context Constraint

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-012
- **Description:** Pod is running under a permissive OpenShift SCC (such as privileged, anyuid, or hostnetwork). These SCCs relax security constraints that would otherwise prevent dangerous configurations.

**Affected Resources (2):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp`
- `vuln-workloads/vuln-app`

**Attack Scenario:**

1. Pod runs under 'privileged' SCC granting full host access
2. Attacker exploits application vulnerability to get shell
3. SCC allows hostPath mounts, host networking, and privilege escalation
4. Attacker escapes container using the elevated privileges the SCC permits

**Remediation:** Use the most restrictive SCC possible. For most workloads, 'restricted' or 'nonroot' SCC is sufficient. Create a custom SCC if specific capabilities are needed.

**Compliance:** FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege

---

### Service Account Secret Access

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-030
- **Description:** Service account has permissions to read secrets cluster-wide or across sensitive namespaces. Secret read access is one of the most dangerous permissions — it provides access to all credentials stored as Kubernetes secrets.

**Affected Resources (2):**

- `vuln-operator/vuln-operator`
- `vuln-operator/vuln-operator`

**Attack Scenario:**

1. Attacker compromises pod with SA that can read secrets
2. Lists all secrets: oc get secrets -A -o yaml
3. Extracts database passwords, TLS private keys, cloud credentials, and API tokens
4. Uses extracted credentials to compromise external systems and pivot beyond the cluster

**Remediation:** Remove cluster-wide secret read permissions. If secret access is required, scope it to specific secret names using resourceNames in the RBAC rule.

**Compliance:** CIS: 5.1.1 - Ensure that the cluster-admin role is only used where required | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege

---

### Cluster-Admin Binding

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-031
- **Description:** A service account is bound to the cluster-admin ClusterRole, granting unrestricted access to all resources in all namespaces. This is the highest privilege level in Kubernetes.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-sa`

**Attack Scenario:**

1. Attacker compromises any pod using this service account
2. Full cluster-admin access — can read all secrets, create pods, modify RBAC
3. Creates backdoor admin accounts and persistent access mechanisms
4. Complete cluster compromise from a single pod

**Remediation:** Remove the cluster-admin ClusterRoleBinding. Create a custom ClusterRole with only the specific permissions required. No workload service account should ever need cluster-admin.

**Compliance:** CIS: 5.1.1 - Ensure that the cluster-admin role is only used where required | FedRAMP: AC-2 [Low, Moderate, High] | NIST 800-53: AC-6 - Least Privilege

---

### Running as Root

- **Severity:** HIGH
- **Rule:** K8S-SEC-004
- **Description:** Container runs as root (UID 0), significantly increasing the impact of any container compromise. Root in-container combined with other misconfigurations can enable container escape.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`

**Attack Scenario:**

1. Attacker exploits application vulnerability to get shell as root
2. Root access enables exploitation of kernel vulnerabilities for container escape
3. If combined with writable hostPath or capabilities, attacker can modify host files
4. Setuid binaries can be used for further privilege escalation

**Remediation:** Set runAsNonRoot: true and specify a non-root runAsUser (e.g., 10000). Ensure the container image is built to run as non-root.

**Insecure Configuration:**

```yaml
securityContext:
  runAsUser: 0
```

**Secure Configuration:**

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 10000
```

**Compliance:** CIS: 5.2.6 - Minimize the admission of root containers | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege

---

### Privilege Escalation Allowed

- **Severity:** HIGH
- **Rule:** K8S-SEC-005
- **Description:** Container allows privilege escalation (allowPrivilegeEscalation is true or not set). Processes inside the container can gain more privileges than their parent process via setuid/setgid binaries.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`

**Attack Scenario:**

1. Attacker gains unprivileged shell in container
2. Finds setuid binary (e.g., su, sudo, or custom binary)
3. Executes setuid binary to escalate from application user to root
4. Root in-container enables further exploitation

**Remediation:** Set allowPrivilegeEscalation: false explicitly in the container securityContext.

**Insecure Configuration:**

```yaml
securityContext:
  allowPrivilegeEscalation: true
```

**Secure Configuration:**

```yaml
securityContext:
  allowPrivilegeEscalation: false
```

**Compliance:** CIS: 5.2.5 - Minimize the admission of containers with allowPrivilegeEscalation | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege

---

### Latest or Untagged Image

- **Severity:** HIGH
- **Rule:** K8S-SEC-007
- **Description:** Container uses an image with the :latest tag or no tag at all. This makes deployments unpredictable and irreproducible — the same manifest may deploy different code at different times.

**Affected Resources (4):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`
- `vuln-workloads/vuln-app (container: `app`)`
- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`
- `vuln-workloads/vuln-app (container: `app`)`

**Attack Scenario:**

1. Attacker compromises the container registry or the image's build pipeline
2. Pushes malicious image with the same :latest tag
3. Next pod restart pulls the backdoored image automatically
4. Attacker gains code execution in the cluster without touching Kubernetes

**Remediation:** Pin all images by immutable SHA256 digest. Use an admission controller to enforce digest pinning.

**Insecure Configuration:**

```yaml
image: nginx:latest
```

**Secure Configuration:**

```yaml
image: nginx@sha256:abc123def456...
```

**Compliance:** CIS: 5.5.1 - Configure Image Provenance using ImagePolicyWebhook | FedRAMP: SI-7 [Moderate, High] | NIST 800-53: SI-7 - Software, Firmware, and Information Integrity

---

### Secret in Environment Variable

- **Severity:** HIGH
- **Rule:** K8S-SEC-009
- **Description:** Sensitive data (passwords, API tokens, private keys) is set directly as a plain-text environment variable in the pod spec. Environment variables are visible in pod definitions, process listings, logs, and crash dumps.

**Affected Resources (4):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`
- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`
- `vuln-workloads/vuln-app (container: `app`)`
- `vuln-workloads/vuln-app (container: `app`)`

**Attack Scenario:**

1. Attacker with pod read permissions runs: oc get pod <name> -o yaml
2. All environment variables including secrets are visible in plaintext
3. Or: attacker compromises the container and runs 'env' to list all secrets
4. Stolen credentials enable lateral movement to databases, APIs, or cloud services

**Remediation:** Store secrets in Kubernetes Secret objects and mount them as files, not environment variables. Rotate any secrets that were previously exposed as env vars.

**Insecure Configuration:**

```yaml
env:
- name: DB_PASSWORD
  value: "supersecret123"
```

**Secure Configuration:**

```yaml
env:
- name: DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: db-credentials
      key: password
```

**Compliance:** CIS: 5.4.1 - Prefer using secrets as files over environment variables | FedRAMP: SC-28 [Moderate, High] | NIST 800-53: SC-28 - Protection of Information at Rest

---

### Operator RBAC Manipulation

- **Severity:** HIGH
- **Rule:** K8S-SEC-016
- **Description:** The operator's service account can create or modify RBAC resources (Roles, ClusterRoles, RoleBindings, ClusterRoleBindings). This allows the operator — or an attacker who compromises it — to grant itself additional permissions.

**Affected Resources (2):**

- `vuln-operator/vuln-operator`
- `vuln-operator/vuln-operator`

**Attack Scenario:**

1. Attacker compromises operator pod
2. Uses SA token to create a new ClusterRoleBinding granting cluster-admin to the compromised SA
3. Now has full cluster admin access
4. Creates backdoor SAs and bindings for persistent access

**Remediation:** Remove create/update/patch verbs on RBAC resources from the operator's role. If RBAC management is required, scope it to specific resource names rather than wildcards.

**Compliance:** CIS: 5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions | FedRAMP: AC-2 [Low, Moderate, High] | NIST 800-53: AC-6 - Least Privilege

---

### Wildcard RBAC Role

- **Severity:** HIGH
- **Rule:** K8S-SEC-032
- **Description:** A ClusterRole or Role uses wildcard (*) for resources and/or verbs, granting access to all current and future API resources with all possible operations.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-sa`

**Attack Scenario:**

1. Wildcard role grants access to resources that may be added in the future
2. Attacker compromises SA bound to this role
3. New CRDs or API resources are automatically accessible without RBAC update
4. Security reviews cannot enumerate the actual access surface of a wildcard role

**Remediation:** Replace wildcard permissions with explicit lists of resources and verbs. Audit which resources the service account actually uses (via audit logs) and restrict to those.

**Insecure Configuration:**

```yaml
rules:
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["*"]
```

**Secure Configuration:**

```yaml
rules:
- apiGroups: [""]
  resources: ["pods", "services"]
  verbs: ["get", "list", "watch"]
```

**Compliance:** CIS: 5.1.3 - Minimize wildcard use in Roles and ClusterRoles | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege

---

### No Resource Limits

- **Severity:** MEDIUM
- **Rule:** K8S-SEC-008
- **Description:** Container has no CPU or memory limits set. A compromised or misbehaving container can consume all node resources, causing denial of service to other workloads.

**Affected Resources (3):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`
- `vuln-workloads/vuln-app (container: `app`)`
- `vuln-operator/vuln-operator`

**Attack Scenario:**

1. Attacker gains shell in container without resource limits
2. Launches crypto-mining or fork bomb to consume all CPU/memory
3. Other pods on the node are starved and crash or become unresponsive
4. Node may become NotReady, triggering cascading failures

**Remediation:** Set both resource requests and limits for CPU and memory on all containers.

**Insecure Configuration:**

```yaml
containers:
- name: app
  image: myapp
```

**Secure Configuration:**

```yaml
containers:
- name: app
  image: myapp
  resources:
    requests:
      cpu: 100m
      memory: 128Mi
    limits:
      cpu: 500m
      memory: 512Mi
```

**Compliance:** CIS: 5.4.1 - Ensure resource requests and limits are set | FedRAMP: SC-5 [Low, Moderate, High] | NIST 800-53: SC-6 - Resource Availability

---

### Missing Network Policy

- **Severity:** MEDIUM
- **Rule:** K8S-SEC-011
- **Description:** No NetworkPolicies exist in this namespace. By default, all pod-to-pod traffic is unrestricted — any pod can communicate with any other pod across all namespaces.

**Affected Resources (2):**

- `vuln-operator/`
- `vuln-workloads/`

**Attack Scenario:**

1. Attacker compromises any pod in the namespace
2. Scans internal network freely — discovers databases, caches, APIs in other namespaces
3. Connects to discovered services (e.g., redis://redis.other-ns.svc:6379)
4. Moves laterally without any network-level restriction

**Remediation:** Create a default-deny NetworkPolicy, then add explicit allow rules for required traffic flows.

**Recommended Configuration:**

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
```

**Compliance:** CIS: 5.3.2 - Ensure NetworkPolicy is configured for all namespaces | FedRAMP: SC-7 [Low, Moderate, High] | NIST 800-53: SC-7 - Boundary Protection

---

### RBAC Escalation Permissions

- **Severity:** MEDIUM
- **Rule:** K8S-SEC-033
- **Description:** Service account has bind, escalate, or impersonate verbs on RBAC resources. These verbs allow a subject to grant itself or others permissions beyond what it currently has — the RBAC equivalent of privilege escalation.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-sa`

**Attack Scenario:**

1. Attacker compromises SA with 'escalate' verb on ClusterRoles
2. Modifies an existing ClusterRole to add wildcard permissions
3. Or uses 'bind' to create a ClusterRoleBinding granting cluster-admin to any SA
4. Achieves full cluster admin access through RBAC self-escalation

**Remediation:** Remove bind, escalate, and impersonate verbs from service account roles unless absolutely required. These verbs should only be held by cluster administrators.

**Compliance:** CIS: 5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege

---

### Unclassified Finding

- **Severity:** MEDIUM
- **Rule:** K8S-SEC-999
- **Description:** This finding does not match a known rule pattern. Review the finding message for details.

**Affected Resources (23):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`
- `vuln-workloads/vuln-app (container: `app`)`
- `vuln-workloads/vuln-app (container: `app`)`
- `vuln-workloads/vuln-app (container: `app`)`
- `vuln-workloads/vuln-app`
- `vuln-operator/vuln-operator`
- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`
- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`
- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`
- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`
- *... and 13 more*

**Attack Scenario:**

Review the specific finding message to assess the security impact.

**Remediation:** Investigate the finding and apply appropriate remediation based on the specific issue described.

---

### Insecure Image Pull Policy

- **Severity:** LOW
- **Rule:** K8S-SEC-014
- **Description:** Container uses imagePullPolicy: Never or imagePullPolicy: IfNotPresent with a mutable tag. The cluster may run stale or tampered images that differ from the registry version.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-8484cbd976-47rwp (container: `operator`)`

**Attack Scenario:**

1. Attacker gains access to a node (e.g., via container escape on another pod)
2. Replaces the cached image on the node with a backdoored version
3. When the pod restarts, it uses the local tampered image (pullPolicy: Never/IfNotPresent)
4. Attacker gains code execution without modifying the registry

**Remediation:** Set imagePullPolicy: Always and pin images by digest. For air-gapped environments, use a trusted internal registry with image verification.

**Insecure Configuration:**

```yaml
imagePullPolicy: Never
```

**Secure Configuration:**

```yaml
imagePullPolicy: Always
image: myapp@sha256:abc123...
```

**Compliance:** CIS: 5.5.1 - Configure Image Provenance using ImagePolicyWebhook | FedRAMP: SI-7 [Moderate, High] | NIST 800-53: SI-7 - Software, Firmware, and Information Integrity

## Verification Results

**3 CONFIRMED** | **52 POTENTIAL**

### Confirmed Findings

- **K8S-SEC-002** Uses HOST NETWORK - Pod can access host's network stack and sniff traffic — Pod confirmed hostNetwork=true at runtime
- **K8S-SEC-003** Uses HOST PID namespace - Can see and kill processes on the host — Pod confirmed hostPID=true at runtime
- **K8S-SEC-001** PRIVILEGED container - Has full access to host devices and can break container i — Container 'operator' confirmed privileged=true at runtime

## Attack Paths

### Container Escape via Privileged + Host Filesystem

**Risk:** Unknown  
**Impact:** Full node compromise — read /etc/shadow, write SSH keys, access kubelet credentials

**Exploitation Steps:**

1. {'step': 1, 'action': 'Compromise vuln-operator/vuln-operator-8484cbd976-47rwp via application vulnerability or supply chain attack', 'finding_index': 2, 'rule_id': 'K8S-SEC-001'}
2. {'step': 2, 'action': 'Use privileged container access to bypass all security controls', 'finding_index': 3, 'rule_id': 'K8S-SEC-006'}
3. {'step': 3, 'action': 'Access host filesystem via mounted sensitive path', 'finding_index': 4, 'rule_id': 'K8S-SEC-006'}
4. {'step': 4, 'action': 'Escape container: read host credentials, install persistence, pivot to other nodes'}

### Network Sniffing via Host Network + Host PID

**Risk:** Unknown  
**Impact:** Network traffic interception, access to host services including kubelet API on localhost

**Exploitation Steps:**

1. {'step': 1, 'action': 'Compromise vuln-operator/vuln-operator-8484cbd976-47rwp which has host network access', 'finding_index': 0, 'rule_id': 'K8S-SEC-002'}
2. {'step': 2, 'action': 'Sniff network traffic on all host interfaces', 'finding_index': 1, 'rule_id': 'K8S-SEC-003'}
3. {'step': 3, 'action': 'Access kubelet API on localhost:10250 to list/exec into other pods'}
4. {'step': 4, 'action': 'Extract service account tokens from other pods on the node'}

### Network Sniffing via Host Network + Host PID

**Risk:** Unknown  
**Impact:** Network traffic interception, access to host services including kubelet API on localhost

**Exploitation Steps:**

1. {'step': 1, 'action': 'Compromise vuln-operator/vuln-operator-8484cbd976-47rwp which has host network access', 'finding_index': 0, 'rule_id': 'K8S-SEC-002'}
2. {'step': 2, 'action': 'Sniff network traffic on all host interfaces'}
3. {'step': 3, 'action': 'Access kubelet API on localhost:10250 to list/exec into other pods'}
4. {'step': 4, 'action': 'Extract service account tokens from other pods on the node'}

### Cluster Admin Takeover

**Risk:** Unknown  
**Impact:** Full cluster admin access — create/delete any resource, access all secrets, modify RBAC

**Exploitation Steps:**

1. {'step': 1, 'action': 'Compromise pod using service account bound to cluster-admin', 'finding_index': 6, 'rule_id': 'K8S-SEC-031'}
2. {'step': 2, 'action': 'Use SA token for full cluster API access'}
3. {'step': 3, 'action': 'Create backdoor ClusterRoleBindings for persistence'}
4. {'step': 4, 'action': 'Access all secrets and workloads across all namespaces'}

### Operator RBAC Manipulation

**Risk:** Unknown  
**Impact:** Operator SA can modify RBAC — create cluster-admin bindings for persistence

**Exploitation Steps:**

1. {'step': 1, 'action': 'Compromise operator pod or its service account token', 'finding_index': 19, 'rule_id': 'K8S-SEC-016'}
2. {'step': 2, 'action': 'Use RBAC manipulation permissions to create new ClusterRoleBindings', 'finding_index': 20, 'rule_id': 'K8S-SEC-016'}
3. {'step': 3, 'action': 'Grant cluster-admin to attacker-controlled service account'}
4. {'step': 4, 'action': 'Maintain persistent cluster access independent of operator'}

### Privilege Escalation via Root + SA RBAC (namespace-level)

**Risk:** Unknown  
**Impact:** Root container compromise leads to credential theft via overpermissioned SA

**Exploitation Steps:**

1. {'step': 1, 'action': 'Exploit vulnerability in vuln-operator/* running as root'}
2. {'step': 2, 'action': 'Use root access to read SA token from /var/run/secrets'}
3. {'step': 3, 'action': 'Leverage SA permissions to access secrets or escalate RBAC'}

### Privilege Escalation via Root + SA RBAC (namespace-level)

**Risk:** Unknown  
**Impact:** Root container compromise leads to credential theft via overpermissioned SA

**Exploitation Steps:**

1. {'step': 1, 'action': 'Exploit vulnerability in vuln-operator/* running as root'}
2. {'step': 2, 'action': 'Use root access to read SA token from /var/run/secrets'}
3. {'step': 3, 'action': 'Leverage SA permissions to access secrets or escalate RBAC'}

## Log Scan Results

| Pod | Matched Patterns |
|-----|------------------|
| `vuln-operator/vuln-operator-8484cbd976-47rwp` | 'AWS Access Key', 'Generic Password/Token' |
| `vuln-workloads/vuln-app` | 'AWS Access Key', 'Generic Password/Token' |

*Raw log data was not transmitted. Only pattern match metadata is included.*

## Appendix

### Methodology

This analysis was performed using kubectl-recon, an automated OpenShift/Kubernetes security scanner. The following checks were performed:

- Pod security scan (privileged containers, host namespace access, root user, privilege escalation, capabilities, read-only filesystem, image security, resource limits, probes, secrets in environment variables, hostPath mounts, service account configuration, AppArmor/SELinux/seccomp profiles)
- RBAC analysis (cluster-admin bindings, wildcard roles, escalation verbs, service account permissions)
- NetworkPolicy coverage analysis
- OpenShift SCC usage analysis
- Pod log scanning for sensitive patterns (API keys, passwords, private keys, tokens)
- Operator discovery and blast radius assessment (RBAC mapping, CRD ownership, webhook registration, namespace access, supply chain, availability)
- Finding verification (3 confirmed, 52 potential)
- Attack path analysis (7 paths identified)

### Disclaimer

*This analysis is based on pod configuration data and cluster state. It may not represent the full security posture of the live environment. Runtime behavior analysis and CVE scanning require additional tools (Falco, Trivy, etc.). It is recommended to perform a comprehensive security audit on the live environment.*
