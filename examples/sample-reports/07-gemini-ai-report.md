# Security Audit Report

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | kubectl-recon v1.1.0 |
| Scan Start | 2026-05-07T11:16:55Z |
| Scan End | 2026-05-07T11:16:55Z |
| Cluster Version | 1.34 |
| Nodes | 2 |
| Scope | operator: vuln-operator |
| Arguments | `--operator vuln-operator --checks pods -o examples/sample-reports/07-gemini-ai-report.md` |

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

The security scan identified **46 findings** across the target environment:

| Severity | Count |
|----------|-------|
| CRITICAL | 7 |
| HIGH | 12 |
| MEDIUM | 26 |
| LOW | 1 |

**Key findings requiring immediate attention:**

- **CRITICAL** — Sensitive Host Path Mount (2 affected resource(s))
- **CRITICAL** — Service Account Secret Access (2 affected resource(s))
- **CRITICAL** — Host Network Access (1 affected resource(s))
- **CRITICAL** — Host PID Namespace Access (1 affected resource(s))
- **CRITICAL** — Privileged Container (1 affected resource(s))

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

## Appendix

### Methodology

This analysis was performed using kubectl-recon, an automated OpenShift/Kubernetes security scanner. The following checks were performed:

- Privileged containers and host namespace access
- Running as root (UID 0) and privilege escalation
- Linux capabilities (dangerous capabilities added)
- Read-only root filesystem enforcement
- Image security (latest tags, digest pinning, registry trust)
- Resource limits and requests (CPU/memory)
- Liveness and readiness probes
- Secrets in environment variables
- HostPath mounts and sensitive path access
- Service account configuration and token mounting
- AppArmor, SELinux, and seccomp profiles
- RBAC analysis (cluster-admin bindings, wildcard roles, escalation verbs)
- NetworkPolicy coverage
- OpenShift SCC usage

### Disclaimer

*This analysis is based on pod configuration data and cluster state. It may not represent the full security posture of the live environment. Runtime behavior analysis and CVE scanning require additional tools (Falco, Trivy, etc.). It is recommended to perform a comprehensive security audit on the live environment.*
