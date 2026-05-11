# Security Audit Report

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | mango v1.5.0 |
| Scan Start | 2026-05-11T16:04:38Z |
| Scan End | 2026-05-11T16:05:12Z |
| Platform | OpenShift (ROSA) 4.19.30 |
| Kubernetes Version | 1.32 |
| Nodes | 2 |
| Scope | operator: vuln-operator |
| Namespaces Scanned | 2 |
| Total Findings | 159 |
| Arguments | `--operator vuln-operator --offline-only --verify --attack-paths -o demo/output/demo-report --format all` |

## Scope & Methodology

### Scope

**Target:** operator: vuln-operator  
**Platform:** OpenShift (ROSA) 4.19.30  
**Nodes:** 2  
**Note:** Managed control plane (AWS) — API server and etcd are not in scope  

### Checks Performed

- Pod security scan (privileged containers, host namespace access, root user, privilege escalation, capabilities, read-only filesystem, image security, resource limits, probes, secrets in environment variables, hostPath mounts, service account configuration, AppArmor/SELinux/seccomp profiles)
- RBAC analysis (cluster-admin bindings, wildcard roles, escalation verbs, service account permissions)
- NetworkPolicy coverage analysis
- OpenShift SCC usage analysis
- Pod log scanning for sensitive patterns (API keys, passwords, private keys, tokens)
- Operator discovery and blast radius assessment (RBAC mapping, CRD ownership, webhook registration, namespace access, supply chain, availability)
- Finding verification (8 confirmed, 153 potential)
- Attack path analysis (7 paths identified)

### Not Tested

The following areas require external tools or manual testing:

- Container image CVE scanning (requires Trivy/Grype)
- Runtime behavior monitoring (requires Falco/auditd)
- mTLS strict enforcement verification (requires service mesh configuration review)
- Sidecar injection bypass testing (requires PeerAuthentication/DestinationRule analysis)

## Operator Access Map

| Property | Value |
|----------|-------|
| Operator | vuln-operator |
| Deployment | vuln-operator |
| Namespace | vuln-operator |
| ServiceAccount | vuln-operator-sa |
| Image | `alpine:latest` |
| Blast Radius | **CRITICAL** |

### Operator Profile

| Property | Value |
|----------|-------|
| Purpose | Database |
| Data Sensitivity | **IMPORTANT** |

**Business Impact:** Compromise gives access to application databases and stored credentials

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
| IMPORTANT | clusterroles | create, bind, escalate, get, list, watch, update, delete | cluster-wide | RBAC manipulation |
| IMPORTANT | clusterrolebindings | create, bind, escalate, get, list, watch, update, delete | cluster-wide | RBAC manipulation |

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

### Blast Radius Diagram

```mermaid
graph LR
    SA["vuln-operator-sa"]
    CRB_cluster_admin["cluster-admin"]
    CRB_vuln_operator_role["vuln-operator-role"]
    CLUSTER(("cluster-wide"))
    NS_vuln_operator["vuln-operator"]
    NS_vuln_workloads["vuln-workloads"]
    CRD_VulnApp{{VulnApp}}
    SA -->|ClusterRoleBinding| CRB_cluster_admin
    SA -->|ClusterRoleBinding| CRB_vuln_operator_role
    SA --> CLUSTER
    SA --> NS_vuln_operator
    SA --> NS_vuln_workloads
    SA -->|manages| CRD_VulnApp
```

## Executive Summary

**Overall Risk Level: Critical**

**Business Impact:** Compromise gives access to application databases and stored credentials

The security scan identified **161 findings** across the target environment:

| Severity | Count |
|----------|-------|
| CRITICAL | 104 |
| IMPORTANT | 28 |
| MODERATE | 6 |
| LOW | 1 |
| INFO | 22 |

**Key findings requiring immediate attention:**

- **CRITICAL** — Unclassified Finding (78 affected resource(s))
- **CRITICAL** — Cluster-Admin Binding (7 affected resource(s))
- **CRITICAL** — Service Account Secret Access (4 affected resource(s))
- **CRITICAL** — Dangerous Effective Capabilities (3 affected resource(s))
- **CRITICAL** — Privileged Container (2 affected resource(s))

**Log Scan Alert:** Sensitive patterns (credentials, API keys) were detected in pod logs. See Log Scan Results section.

## Exploitability Overview

Which findings are exploitable from each attacker position:

| Attacker Position | Findings | Critical | Important | Moderate | Low |
|-------------------|----------|----------|-----------|----------|-----|
| External Attacker | 1 | 0 | 1 | 0 | 0 |
| Malicious Tenant | 7 | 1 | 3 | 2 | 0 |
| Low-Privilege User | 9 | 5 | 3 | 1 | 0 |
| Compromised Pod | 20 | 10 | 7 | 3 | 0 |
| Insider/Elevated | 3 | 1 | 1 | 0 | 1 |

## Detailed Findings

---

### Privileged Container

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-001
- **Description:** Container runs with privileged: true, granting full access to all host devices and the ability to bypass all Linux security controls. This effectively removes container isolation.

**Affected Resources (2):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/vuln-operator`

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

**Compliance:** CIS: 5.2.1 - Minimize the admission of privileged containers | FedRAMP: AC-6(9) [Moderate, High] | NIST 800-53: AC-6(9) - Least Privilege: Log Use of Privileged Functions | PCI DSS: 2.2.1 - Secure configuration standards | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** If you have shell in this pod, you own the node. Check for exposed services (Route/Ingress/NodePort) that could give initial access to the application.

---

### Host Network Access

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-002
- **Description:** Pod uses hostNetwork: true, sharing the node's network namespace. The pod can bind to any port on the host, access all network interfaces, and sniff traffic from other pods on the same node.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2`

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

**Compliance:** CIS: 5.2.4 - Minimize the admission of containers with hostNetwork | FedRAMP: SC-7 [Low, Moderate, High] | NIST 800-53: SC-7 - Boundary Protection | PCI DSS: 1.3.1 - Restrict inbound traffic to CDE | HIPAA: 164.312(e)(1) - Transmission Security | SOC 2: CC6.6 - System Boundaries

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** Host network gives access to node-level services (kubelet, etcd, metadata). Check for exposed application endpoints first.

---

### Host PID Namespace Access

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-003
- **Description:** Pod uses hostPID: true, allowing it to see and interact with all processes on the host node. This includes processes from other containers and system daemons.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2`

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

**Compliance:** CIS: 5.2.2 - Minimize the admission of containers with hostPID | FedRAMP: AC-3 [Low, Moderate, High] | NIST 800-53: SC-39 - Process Isolation | PCI DSS: 2.2.1 - Secure configuration standards | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** Host PID namespace allows process inspection and ptrace. Combine with CAP_SYS_PTRACE for credential harvesting from host processes.

---

### Sensitive Host Path Mount

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-006
- **Description:** Pod mounts a sensitive host filesystem path (such as /, /etc, /var, /proc, or /sys). This breaks container isolation by giving direct read/write access to host files.

**Affected Resources (2):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2`
- `vuln-operator/vuln-operator-5478d59848-j8lj2`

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

**Compliance:** CIS: 5.2.13 - Minimize the admission of containers with host path volumes | FedRAMP: SC-4 [Moderate, High] | NIST 800-53: SC-4 - Information in Shared System Resources | PCI DSS: 2.2.1 - Secure configuration standards | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** Writable host paths to /etc, /var/run, or /root enable persistence and credential theft. Check mount targets for sensitive directories.

---

### Secret Exposure in Logs

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-010
- **Description:** Pod logs contain patterns matching sensitive data — API keys, passwords, private keys, or tokens. Log data is often stored long-term, forwarded to centralized logging, and accessible to operators without the same access controls as secrets.

**Affected Resources (2):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2`
- `vuln-workloads/vuln-app`

**Attack Scenario:**

1. Attacker gains access to log aggregation system (Elasticsearch, Splunk, CloudWatch)
2. Searches logs for credential patterns (AKIA, password=, Bearer, BEGIN PRIVATE KEY)
3. Extracts valid credentials from log entries
4. Uses stolen credentials to access databases, cloud APIs, or external services

**Remediation:** Sanitize application logging to redact sensitive values. Use structured logging with explicit allow-lists for logged fields. Review and rotate any credentials found in existing logs.

**Compliance:** CIS: 5.1.2 - Minimize access to secrets | FedRAMP: AU-3 [Low, Moderate, High] | NIST 800-53: AU-3 - Content of Audit Records | PCI DSS: 3.4 - Render PAN unreadable | HIPAA: 164.312(b) - Audit Controls | SOC 2: CC7.2 - Security Events

**Exploitability:** Low-Privilege User, Insider/Elevated | Prerequisite: none
**Pentester Note:** Credentials in logs are immediately usable. Check oc logs for the affected pod. Rotate exposed credentials immediately.

---

### Permissive Security Context Constraint

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-012
- **Description:** Pod is running under a permissive OpenShift SCC (such as privileged, anyuid, or hostnetwork). These SCCs relax security constraints that would otherwise prevent dangerous configurations.

**Affected Resources (2):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2`
- `vuln-workloads/vuln-app`

**Attack Scenario:**

1. Pod runs under 'privileged' SCC granting full host access
2. Attacker exploits application vulnerability to get shell
3. SCC allows hostPath mounts, host networking, and privilege escalation
4. Attacker escapes container using the elevated privileges the SCC permits

**Remediation:** Use the most restrictive SCC possible. For most workloads, 'restricted' or 'nonroot' SCC is sufficient. Create a custom SCC if specific capabilities are needed.

**Compliance:** FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege

**Exploitability:** Low-Privilege User, Malicious Tenant | Prerequisite: none
**Pentester Note:** Permissive SCCs (anyuid, privileged) allow deploying pods with elevated privileges. Try deploying a privileged pod.

---

### Service Account Secret Access

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-030
- **Description:** Service account has permissions to read secrets cluster-wide or across sensitive namespaces. Secret read access is one of the most dangerous permissions — it provides access to all credentials stored as Kubernetes secrets.

**Affected Resources (4):**

- `vuln-operator/vuln-operator`
- `vuln-operator/vuln-operator`
- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator-sa`

**Attack Scenario:**

1. Attacker compromises pod with SA that can read secrets
2. Lists all secrets: oc get secrets -A -o yaml
3. Extracts database passwords, TLS private keys, cloud credentials, and API tokens
4. Uses extracted credentials to compromise external systems and pivot beyond the cluster

**Remediation:** Remove cluster-wide secret read permissions. If secret access is required, scope it to specific secret names using resourceNames in the RBAC rule.

**Compliance:** CIS: 5.1.1 - Ensure that the cluster-admin role is only used where required | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege | PCI DSS: 7.1 - Restrict access by business need | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod, Low-Privilege User | Prerequisite: sa_token_theft
**Pentester Note:** SA has broad permissions. Enumerate what it can access across namespaces with auth can-i --list.

---

### Cluster-Admin Binding

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-031
- **Description:** A service account is bound to the cluster-admin ClusterRole, granting unrestricted access to all resources in all namespaces. This is the highest privilege level in Kubernetes.

**Affected Resources (7):**

- `vuln-operator/vuln-operator-sa`
- `User 'backplane-cluster-admin'/`
- `User 'system/`
- `User 'system/`
- `User 'backplane-cluster-admin'/`
- `User 'system/`
- `User 'system/`

**Attack Scenario:**

1. Attacker compromises any pod using this service account
2. Full cluster-admin access — can read all secrets, create pods, modify RBAC
3. Creates backdoor admin accounts and persistent access mechanisms
4. Complete cluster compromise from a single pod

**Remediation:** Remove the cluster-admin ClusterRoleBinding. Create a custom ClusterRole with only the specific permissions required. No workload service account should ever need cluster-admin.

**Compliance:** CIS: 5.1.1 - Ensure that the cluster-admin role is only used where required | FedRAMP: AC-2 [Low, Moderate, High] | NIST 800-53: AC-6 - Least Privilege | PCI DSS: 7.1 - Restrict access by business need | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod | Prerequisite: sa_token_theft
**Pentester Note:** Cluster-admin = full cluster compromise. Prioritize getting shell in this pod or stealing this token.

---

### Dangerous Effective Capabilities

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-061
- **Description:** Container has dangerous Linux capabilities at runtime that enable privilege escalation, container escape, or network attacks. Checked via /proc/self/status CapEff bitmask.

**Affected Resources (3):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`

**Attack Scenario:**

1. Attacker gains shell inside container
2. Reads effective capabilities from /proc/self/status
3. Uses CAP_SYS_ADMIN to mount host filesystem
4. Or uses CAP_NET_RAW for ARP spoofing and traffic interception
5. Or uses CAP_SETUID to become root

**Remediation:** Drop all capabilities and add only those specifically required. Use securityContext.capabilities.drop: ['ALL'] and add back only what's needed.

**Compliance:** CIS: 5.2.8 - Minimize the admission of containers with added capabilities | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege | PCI DSS: 2.2.1 - Secure configuration standards | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** CAP_SYS_ADMIN enables cgroup escape, CAP_SYS_PTRACE enables process injection, CAP_NET_ADMIN enables traffic interception.

---

### Impersonation Permission

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-068
- **Description:** Service account has impersonate permissions, allowing it to act as any other user or service account. This enables privilege escalation to any identity in the cluster.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-sa`

**Attack Scenario:**

1. Compromise SA with impersonate permissions
2. Impersonate cluster-admin user or a highly privileged SA
3. Perform any action in the cluster as the impersonated identity
4. Difficult to trace — audit logs show the impersonated identity, not the attacker

**Remediation:** Remove impersonate verb from service account roles. If impersonation is required, restrict to specific users/groups via RBAC.

**Compliance:** CIS: 5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege | PCI DSS: 7.1 - Restrict access by business need | HIPAA: 164.312(d) - Authentication | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod, Low-Privilege User | Prerequisite: sa_token_theft
**Pentester Note:** Impersonation allows acting as any user/SA. Test: kubectl auth can-i --as=system:admin --list.

---

### Namespace Run-Level Escalation

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-100
- **Description:** A service account has permission to create or update namespaces. This allows setting the openshift.io/run-level label to bypass all admission controls and deploy fully privileged pods.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-sa`

**Attack Scenario:**

1. Use SA token to create a new namespace with openshift.io/run-level=0
2. All admission plugins are bypassed in the new namespace
3. Deploy a privileged pod with host access
4. Escape to host — full cluster compromise from a namespace create permission

**Remediation:** Restrict namespace create and update permissions to cluster administrators only. Use admission webhooks (OPA/Gatekeeper) to block the openshift.io/run-level label on user-created namespaces.

**Compliance:** CIS: 5.1.1 - Ensure RBAC is in use | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege | PCI DSS: 7.1 - Restrict access by business need | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod, Low-Privilege User | Prerequisite: sa_token_theft
**Pentester Note:** Create a namespace with 'oc new-project pwned --labels=openshift.io/run-level=0', then deploy a privileged pod. This is a direct path to cluster compromise from namespace create permission.

---

### Unclassified Finding

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-999
- **Description:** This finding does not match a known rule pattern. Review the finding message for details.

**Affected Resources (78):**

- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator`
- `vuln-operator/vuln-operator`
- `Group 'system/`
- `Group 'system/`
- `Group 'system/`
- `Group 'system/`
- `Group 'system/`
- *... and 68 more*

**Attack Scenario:**

Review the specific finding message to assess the security impact.

**Remediation:** Investigate the finding and apply appropriate remediation based on the specific issue described.

**Exploitability:** Compromised Pod | Prerequisite: none
**Pentester Note:** Unclassified finding. Read the finding message for context.

---

### Running as Root

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-004
- **Description:** Container runs as root (UID 0), significantly increasing the impact of any container compromise. Root in-container combined with other misconfigurations can enable container escape.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`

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

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** Root inside a container enables kernel exploits and capability abuse. Check if other escape vectors (hostPath, capabilities) are also present.

---

### Privilege Escalation Allowed

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-005
- **Description:** Container allows privilege escalation (allowPrivilegeEscalation is true or not set). Processes inside the container can gain more privileges than their parent process via setuid/setgid binaries.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`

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

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** Enables SUID/SGID exploitation and kernel-level privilege escalation. Combine with K8S-SEC-060 (SUID binaries).

---

### Latest or Untagged Image

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-007
- **Description:** Container uses an image with the :latest tag or no tag at all. This makes deployments unpredictable and irreproducible — the same manifest may deploy different code at different times.

**Affected Resources (4):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-workloads/vuln-app (container: app)`
- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-workloads/vuln-app (container: app)`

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

**Exploitability:** External Attacker, Insider/Elevated | Prerequisite: registry_access
**Pentester Note:** Mutable tags allow silent image replacement. If you can push to the registry, the next pod restart pulls your image.

---

### Secret in Environment Variable

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-009
- **Description:** Sensitive data (passwords, API tokens, private keys) is set directly as a plain-text environment variable in the pod spec. Environment variables are visible in pod definitions, process listings, logs, and crash dumps.

**Affected Resources (4):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-workloads/vuln-app (container: app)`
- `vuln-workloads/vuln-app (container: app)`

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

**Compliance:** CIS: 5.4.1 - Prefer using secrets as files over environment variables | FedRAMP: SC-28 [Moderate, High] | NIST 800-53: SC-28 - Protection of Information at Rest | PCI DSS: 3.4 - Render PAN unreadable | HIPAA: 164.312(a)(2)(iv) - Encryption | SOC 2: CC6.7 - Data Classification

**Exploitability:** Compromised Pod, Low-Privilege User | Prerequisite: pod_compromise
**Pentester Note:** Secrets in env vars are visible via /proc/*/environ, kubectl describe, or API. Check if the secret grants access to external services.

---

### Weak Pod Security Admission

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-013
- **Description:** Namespace has no Pod Security Admission (PSA) enforce label, or enforce is set to 'privileged'. PSA is the built-in Kubernetes mechanism for enforcing pod security standards.

**Affected Resources (2):**

- `vuln-operator/`
- `vuln-workloads/`

**Attack Scenario:**

1. Without PSA enforcement, any user with pod-create permissions can deploy privileged containers
2. Attacker creates a privileged pod with hostPath mount to /
3. No admission controller blocks the request
4. Attacker uses the privileged pod to escape to the host

**Remediation:** Set the PSA enforce label to 'restricted' (strongest) or 'baseline' (minimum). Apply to the namespace metadata labels.

**Recommended Configuration:**

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: my-namespace
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/warn: restricted
```

**Compliance:** CIS: 5.7.1 - Create administrative boundaries using namespaces | FedRAMP: CM-6 [Low, Moderate, High] | NIST 800-53: CM-6 - Configuration Settings

**Exploitability:** Low-Privilege User, Malicious Tenant | Prerequisite: none
**Pentester Note:** PSA in warn-only mode logs violations but doesn't block them. Deploy a privileged pod to test enforcement.

---

### Operator RBAC Manipulation

- **Severity:** IMPORTANT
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

**Exploitability:** Compromised Pod | Prerequisite: sa_token_theft
**Pentester Note:** Operator can modify its own RBAC. Escalate permissions beyond what was originally granted.

---

### Plaintext Internal Service

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-025
- **Description:** Internal service communicates over plaintext HTTP (port 80, 8080, etc.) without TLS encryption. Traffic can be intercepted by any pod with network access.

**Affected Resources (2):**

- `Cluster/`
- `Cluster/`

**Attack Scenario:**

1. Attacker gains shell in any pod in the same network segment
2. Sniffs traffic to the plaintext service using tcpdump or similar
3. Captures authentication tokens, session cookies, or API keys in transit
4. Replays captured credentials to impersonate legitimate clients

**Remediation:** Enable TLS for all internal services. Use a service mesh for automatic mTLS or configure TLS termination at the service level.

**Compliance:** FedRAMP: SC-8 [Moderate, High] | NIST 800-53: SC-8 - Transmission Confidentiality and Integrity

**Exploitability:** Compromised Pod, Malicious Tenant | Prerequisite: network_position
**Pentester Note:** Plaintext services expose data in transit. Check for credentials, tokens, or PII in the traffic.

---

### Wildcard RBAC Role

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-032
- **Description:** A ClusterRole or Role uses wildcard (*) for resources and/or verbs, granting access to all current and future API resources with all possible operations.

**Affected Resources (9):**

- `vuln-operator/vuln-operator-sa`
- `ClusterRole 'cluster-reader'/`
- `ClusterRole 'dedicated-admins-cluster'/`
- `ClusterRole 'dedicated-admins-project'/`
- `ClusterRole 'dedicated-readers'/`
- `ClusterRole 'cluster-reader'/`
- `ClusterRole 'dedicated-admins-cluster'/`
- `ClusterRole 'dedicated-admins-project'/`
- `ClusterRole 'dedicated-readers'/`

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

**Exploitability:** Compromised Pod, Low-Privilege User | Prerequisite: sa_token_theft
**Pentester Note:** Wildcard roles grant access to all resources in scope. Test for secret read, pod exec, and escalation.

---

### CronJob Persistence

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-064
- **Description:** Service account can create CronJobs, enabling scheduled persistence. An attacker can create a CronJob that runs periodically to maintain access, exfiltrate data, or re-establish backdoors.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-sa`

**Attack Scenario:**

1. Compromise SA with CronJob creation permissions
2. Create CronJob that runs every hour to check and re-create backdoor ClusterRoleBinding
3. Persistence survives manual cleanup — attacker access is restored on next CronJob execution

**Remediation:** Remove create verb on cronjobs and jobs from service account roles unless explicitly required for the operator's function.

**Compliance:** FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege

**Exploitability:** Compromised Pod | Prerequisite: sa_token_theft
**Pentester Note:** Create a CronJob that runs periodically to maintain access. Survives pod deletion.

---

### Webhook Cross-Tenant Scope

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-087
- **Description:** A mutating or validating webhook installed from a tenant namespace applies cluster-wide or to other tenant namespaces. The webhook owner can intercept or block pod creation across tenants.

**Affected Resources (2):**

- `Group 'system/`
- `Group 'system/`

**Attack Scenario:**

1. Tenant A installs a MutatingWebhookConfiguration with no namespaceSelector
2. Webhook intercepts pod creation in all namespaces including tenant B
3. Webhook modifies pod specs to inject sidecars, mount secrets, or change images
4. Tenant A gains control over tenant B's workloads

**Remediation:** Restrict webhook creation to platform team namespaces. Require namespaceSelector on all webhooks. Use admission policies to block tenant-scoped webhook creation.

**Compliance:** FedRAMP: SI-7 [Moderate, High] | NIST 800-53: SI-7 - Software Integrity | PCI DSS: 2.2.1 - Secure configuration standards | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Malicious Tenant | Prerequisite: none
**Pentester Note:** A MutatingWebhook from another tenant can modify your pods. Check what mutations it applies.

---

### No Resource Limits

- **Severity:** MODERATE
- **Rule:** K8S-SEC-008
- **Description:** Container has no CPU or memory limits set. A compromised or misbehaving container can consume all node resources, causing denial of service to other workloads.

**Affected Resources (3):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-workloads/vuln-app (container: app)`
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

**Exploitability:** Compromised Pod, Malicious Tenant | Prerequisite: pod_compromise
**Pentester Note:** Resource exhaustion DoS — a pod without limits can starve co-located workloads. Lower priority unless targeting availability.

---

### Missing Network Policy

- **Severity:** MODERATE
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

**Compliance:** CIS: 5.3.2 - Ensure NetworkPolicy is configured for all namespaces | FedRAMP: SC-7 [Low, Moderate, High] | NIST 800-53: SC-7 - Boundary Protection | PCI DSS: 1.2 - Network segmentation controls | HIPAA: 164.312(e)(1) - Transmission Security | SOC 2: CC6.6 - System Boundaries

**Exploitability:** Compromised Pod, Malicious Tenant | Prerequisite: none
**Pentester Note:** No NetworkPolicy means unrestricted lateral movement. Test service reachability from your current pod.

---

### RBAC Escalation Permissions

- **Severity:** MODERATE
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

**Exploitability:** Compromised Pod, Low-Privilege User | Prerequisite: sa_token_theft
**Pentester Note:** Escalation verbs allow self-promotion to cluster-admin. Create a ClusterRoleBinding granting yourself full access.

---

### Insecure Image Pull Policy

- **Severity:** LOW
- **Rule:** K8S-SEC-014
- **Description:** Container uses imagePullPolicy: Never or imagePullPolicy: IfNotPresent with a mutable tag. The cluster may run stale or tampered images that differ from the registry version.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`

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

**Exploitability:** Insider/Elevated | Prerequisite: node_access
**Pentester Note:** Always pull policy disabled means cached images are used. If you can poison the node image cache, workloads pull your image.

---

### Missing ResourceQuota

- **Severity:** INFO
- **Rule:** K8S-SEC-088
- **Description:** Tenant namespace has no ResourceQuota configured. A tenant can consume unbounded cluster resources (CPU, memory, storage, pods), starving other tenants.

**Affected Resources (22):**

- `openshift-cluster-machine-approver/`
- `openshift-config/`
- `openshift-config-managed/`
- `openshift-dns/`
- `openshift-dns-operator/`
- `openshift-kube-apiserver-operator/`
- `openshift-kube-controller-manager-operator/`
- `openshift-kube-scheduler-operator/`
- `openshift-multus/`
- `openshift-network-operator/`
- *... and 12 more*

**Attack Scenario:**

1. Malicious or misconfigured tenant creates many pods or large resource requests
2. Cluster resources are exhausted
3. Other tenants' pods cannot schedule or are evicted
4. Denial of service across the cluster

**Remediation:** Configure ResourceQuota for every tenant namespace with limits on pods, requests.cpu, requests.memory, limits.cpu, limits.memory, and persistentvolumeclaims.

**Compliance:** CIS: 5.4.1 - Ensure Resource Quotas are configured | FedRAMP: SC-5 [Low, Moderate, High] | NIST 800-53: SC-6 - Resource Availability | PCI DSS: 2.2.1 - Secure configuration standards | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Malicious Tenant | Prerequisite: none
**Pentester Note:** No ResourceQuota means a single tenant can exhaust CPU/memory/storage. Deploy resource-hungry pods to test.

## Remediation Roadmap

### Immediate (Critical Risk)

1. **Host Network Access** — Remove hostNetwork: true. Use Service type LoadBalancer or Ingress/Route for external access. If host port binding is ne [K8S-SEC-002] (1 resource(s))
2. **Host PID Namespace Access** — Remove hostPID: true. Use dedicated monitoring tools (Prometheus node-exporter with proper RBAC) instead of direct host  [K8S-SEC-003] (1 resource(s))
3. **Privileged Container** — Remove privileged: true from the container securityContext. Use specific Linux capabilities instead of full privileged a [K8S-SEC-001] (2 resource(s))
4. **Dangerous Effective Capabilities** — Drop all capabilities and add only those specifically required. Use securityContext.capabilities.drop: ['ALL'] and add b [K8S-SEC-061] (3 resource(s))
5. **Sensitive Host Path Mount** — Replace hostPath volumes with PersistentVolumes backed by a CSI driver. If host access is unavoidable, mount the minimum [K8S-SEC-006] (2 resource(s))
6. **Permissive Security Context Constraint** — Use the most restrictive SCC possible. For most workloads, 'restricted' or 'nonroot' SCC is sufficient. Create a custom  [K8S-SEC-012] (2 resource(s))
7. **Cluster-Admin Binding** — Remove the cluster-admin ClusterRoleBinding. Create a custom ClusterRole with only the specific permissions required. No [K8S-SEC-031] (7 resource(s))
8. **Impersonation Permission** — Remove impersonate verb from service account roles. If impersonation is required, restrict to specific users/groups via  [K8S-SEC-068] (1 resource(s))
9. **Namespace Run-Level Escalation** — Restrict namespace create and update permissions to cluster administrators only. Use admission webhooks (OPA/Gatekeeper) [K8S-SEC-100] (1 resource(s))
10. **Unclassified Finding** — Investigate the finding and apply appropriate remediation based on the specific issue described. [K8S-SEC-999] (78 resource(s))
11. **Service Account Secret Access** — Remove cluster-wide secret read permissions. If secret access is required, scope it to specific secret names using resou [K8S-SEC-030] (4 resource(s))
12. **Secret Exposure in Logs** — Sanitize application logging to redact sensitive values. Use structured logging with explicit allow-lists for logged fie [K8S-SEC-010] (2 resource(s))

### Short-Term (High Risk)

1. **Running as Root** — Set runAsNonRoot: true and specify a non-root runAsUser (e.g., 10000). Ensure the container image is built to run as non [K8S-SEC-004] (1 resource(s))
2. **Privilege Escalation Allowed** — Set allowPrivilegeEscalation: false explicitly in the container securityContext. [K8S-SEC-005] (1 resource(s))
3. **Latest or Untagged Image** — Pin all images by immutable SHA256 digest. Use an admission controller to enforce digest pinning. [K8S-SEC-007] (4 resource(s))
4. **Secret in Environment Variable** — Store secrets in Kubernetes Secret objects and mount them as files, not environment variables. Rotate any secrets that w [K8S-SEC-009] (4 resource(s))
5. **Wildcard RBAC Role** — Replace wildcard permissions with explicit lists of resources and verbs. Audit which resources the service account actua [K8S-SEC-032] (9 resource(s))
6. **Webhook Cross-Tenant Scope** — Restrict webhook creation to platform team namespaces. Require namespaceSelector on all webhooks. Use admission policies [K8S-SEC-087] (2 resource(s))
7. **CronJob Persistence** — Remove create verb on cronjobs and jobs from service account roles unless explicitly required for the operator's functio [K8S-SEC-064] (1 resource(s))
8. **Plaintext Internal Service** — Enable TLS for all internal services. Use a service mesh for automatic mTLS or configure TLS termination at the service  [K8S-SEC-025] (2 resource(s))
9. **Weak Pod Security Admission** — Set the PSA enforce label to 'restricted' (strongest) or 'baseline' (minimum). Apply to the namespace metadata labels. [K8S-SEC-013] (2 resource(s))
10. **Operator RBAC Manipulation** — Remove create/update/patch verbs on RBAC resources from the operator's role. If RBAC management is required, scope it to [K8S-SEC-016] (2 resource(s))

### Medium-Term (Hardening)

1. **No Resource Limits** — Set both resource requests and limits for CPU and memory on all containers. [K8S-SEC-008] (3 resource(s))
2. **Missing Network Policy** — Create a default-deny NetworkPolicy, then add explicit allow rules for required traffic flows. [K8S-SEC-011] (2 resource(s))
3. **RBAC Escalation Permissions** — Remove bind, escalate, and impersonate verbs from service account roles unless absolutely required. These verbs should o [K8S-SEC-033] (1 resource(s))
4. **Insecure Image Pull Policy** — Set imagePullPolicy: Always and pin images by digest. For air-gapped environments, use a trusted internal registry with  [K8S-SEC-014] (1 resource(s))

## Compliance Mapping

### CIS Kubernetes Benchmark

| Control | Findings | Severity |
|---------|----------|----------|
| 5.1.1 - Ensure RBAC is in use | K8S-SEC-100 | CRITICAL |
| 5.1.1 - Ensure that the cluster-admin role is only used where required | K8S-SEC-031, K8S-SEC-030 | CRITICAL |
| 5.1.2 - Minimize access to secrets | K8S-SEC-010 | CRITICAL |
| 5.1.3 - Minimize wildcard use in Roles and ClusterRoles | K8S-SEC-032 | IMPORTANT |
| 5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions | K8S-SEC-068, K8S-SEC-016, K8S-SEC-033 | CRITICAL |
| 5.2.1 - Minimize the admission of privileged containers | K8S-SEC-001 | CRITICAL |
| 5.2.13 - Minimize the admission of containers with host path volumes | K8S-SEC-006 | CRITICAL |
| 5.2.2 - Minimize the admission of containers with hostPID | K8S-SEC-003 | CRITICAL |
| 5.2.4 - Minimize the admission of containers with hostNetwork | K8S-SEC-002 | CRITICAL |
| 5.2.5 - Minimize the admission of containers with allowPrivilegeEscalation | K8S-SEC-005 | IMPORTANT |
| 5.2.6 - Minimize the admission of root containers | K8S-SEC-004 | IMPORTANT |
| 5.2.8 - Minimize the admission of containers with added capabilities | K8S-SEC-061 | CRITICAL |
| 5.3.2 - Ensure NetworkPolicy is configured for all namespaces | K8S-SEC-011 | MODERATE |
| 5.4.1 - Ensure Resource Quotas are configured | K8S-SEC-088 | INFO |
| 5.4.1 - Ensure resource requests and limits are set | K8S-SEC-008 | MODERATE |
| 5.4.1 - Prefer using secrets as files over environment variables | K8S-SEC-009 | IMPORTANT |
| 5.5.1 - Configure Image Provenance using ImagePolicyWebhook | K8S-SEC-007, K8S-SEC-014 | IMPORTANT |
| 5.7.1 - Create administrative boundaries using namespaces | K8S-SEC-013 | IMPORTANT |

### NIST 800-53

| Control | Findings | Severity |
|---------|----------|----------|
| AC-2 - Account Management | K8S-SEC-031, K8S-SEC-016 | CRITICAL |
| AC-2(7) - Privileged User Accounts | K8S-SEC-031 | CRITICAL |
| AC-3 - Access Enforcement | K8S-SEC-003, K8S-SEC-006, K8S-SEC-068, K8S-SEC-032, K8S-SEC-087, K8S-SEC-013, K8S-SEC-016, K8S-SEC-033 | CRITICAL |
| AC-4 - Information Flow Enforcement | K8S-SEC-002, K8S-SEC-011 | CRITICAL |
| AC-6 - Least Privilege | K8S-SEC-003, K8S-SEC-061, K8S-SEC-012, K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-004, K8S-SEC-005, K8S-SEC-032, K8S-SEC-064, K8S-SEC-016, K8S-SEC-033 | CRITICAL |
| AC-6(10) - Least Privilege: Prohibit Non-Privileged Users from Executing Privileged Functions | K8S-SEC-001, K8S-SEC-005 | CRITICAL |
| AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions | K8S-SEC-030 | CRITICAL |
| AC-6(2) - Non-Privileged Access for Nonsecurity Functions | K8S-SEC-004, K8S-SEC-033 | IMPORTANT |
| AC-6(9) - Least Privilege: Log Use of Privileged Functions | K8S-SEC-001, K8S-SEC-012 | CRITICAL |
| AC-6(9) - Log Use of Privileged Functions | K8S-SEC-100 | CRITICAL |
| AU-12 - Audit Record Generation | K8S-SEC-010 | CRITICAL |
| AU-3 - Content of Audit Records | K8S-SEC-010 | CRITICAL |
| CM-2 - Baseline Configuration | K8S-SEC-007 | IMPORTANT |
| CM-3 - Configuration Change Control | K8S-SEC-014 | LOW |
| CM-5 - Access Restrictions for Change | K8S-SEC-087 | IMPORTANT |
| CM-6 - Configuration Settings | K8S-SEC-013 | IMPORTANT |
| CM-6(1) - Automated Management, Application, and Verification | K8S-SEC-013 | IMPORTANT |
| CM-7 - Least Functionality | K8S-SEC-012, K8S-SEC-032 | CRITICAL |
| CM-7(1) - Least Functionality: Periodic Review | K8S-SEC-001, K8S-SEC-004 | CRITICAL |
| CP-2 - Contingency Plan | K8S-SEC-008 | MODERATE |
| IA-5 - Authenticator Management | K8S-SEC-009 | IMPORTANT |
| IA-5(7) - No Embedded Unencrypted Static Authenticators | K8S-SEC-009 | IMPORTANT |
| SA-12 - Supply Chain Protection | K8S-SEC-007 | IMPORTANT |
| SC-28 - Protection of Information at Rest | K8S-SEC-006, K8S-SEC-009 | CRITICAL |
| SC-28(1) - Cryptographic Protection | K8S-SEC-009 | IMPORTANT |
| SC-39 - Process Isolation | K8S-SEC-003, K8S-SEC-061 | CRITICAL |
| SC-4 - Information in Shared System Resources | K8S-SEC-006 | CRITICAL |
| SC-5 - Denial-of-Service Protection | K8S-SEC-008, K8S-SEC-088 | MODERATE |
| SC-6 - Resource Availability | K8S-SEC-008, K8S-SEC-088 | MODERATE |
| SC-7 - Boundary Protection | K8S-SEC-002, K8S-SEC-011 | CRITICAL |
| SC-7(5) - Deny by Default / Allow by Exception | K8S-SEC-002, K8S-SEC-011 | CRITICAL |
| SC-8 - Transmission Confidentiality and Integrity | K8S-SEC-025 | IMPORTANT |
| SC-8(1) - Cryptographic Protection | K8S-SEC-025 | IMPORTANT |
| SI-11 - Error Handling | K8S-SEC-010 | CRITICAL |
| SI-4 - System Monitoring | K8S-SEC-010 | CRITICAL |
| SI-7 - Software Integrity | K8S-SEC-087 | IMPORTANT |
| SI-7 - Software, Firmware, and Information Integrity | K8S-SEC-007, K8S-SEC-064, K8S-SEC-014 | IMPORTANT |
| SI-7(1) - Integrity Checks | K8S-SEC-007, K8S-SEC-014 | IMPORTANT |

### FedRAMP

| Control | Findings | Severity |
|---------|----------|----------|
| AC-2 [Low, Moderate, High] | K8S-SEC-031, K8S-SEC-016 | CRITICAL |
| AC-3 [Low, Moderate, High] | K8S-SEC-003, K8S-SEC-006, K8S-SEC-068, K8S-SEC-013 | CRITICAL |
| AC-4 [Moderate, High] | K8S-SEC-002, K8S-SEC-011 | CRITICAL |
| AC-6 [Moderate, High] | K8S-SEC-003, K8S-SEC-061, K8S-SEC-012, K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-004, K8S-SEC-005, K8S-SEC-032, K8S-SEC-064, K8S-SEC-016, K8S-SEC-033 | CRITICAL |
| AC-6(10) [Moderate, High] | K8S-SEC-001, K8S-SEC-030, K8S-SEC-005 | CRITICAL |
| AC-6(2) [Moderate, High] | K8S-SEC-004, K8S-SEC-033 | IMPORTANT |
| AC-6(9) [Moderate, High] | K8S-SEC-001, K8S-SEC-100 | CRITICAL |
| AU-12 [Low, Moderate, High] | K8S-SEC-010 | CRITICAL |
| AU-3 [Low, Moderate, High] | K8S-SEC-010 | CRITICAL |
| CM-2 [Low, Moderate, High] | K8S-SEC-007 | IMPORTANT |
| CM-3 [Moderate, High] | K8S-SEC-014 | LOW |
| CM-5 [Moderate, High] | K8S-SEC-087 | IMPORTANT |
| CM-6 [Low, Moderate, High] | K8S-SEC-013 | IMPORTANT |
| CM-7 [Low, Moderate, High] | K8S-SEC-012, K8S-SEC-032 | CRITICAL |
| CM-7(1) [Moderate, High] | K8S-SEC-001 | CRITICAL |
| IA-5 [Low, Moderate, High] | K8S-SEC-009 | IMPORTANT |
| IA-5(7) [Moderate, High] | K8S-SEC-009 | IMPORTANT |
| SC-28 [Moderate, High] | K8S-SEC-006, K8S-SEC-009 | CRITICAL |
| SC-39 [Moderate, High] | K8S-SEC-061 | CRITICAL |
| SC-4 [Moderate, High] | K8S-SEC-006 | CRITICAL |
| SC-5 [Low, Moderate, High] | K8S-SEC-008, K8S-SEC-088 | MODERATE |
| SC-6 [High] | K8S-SEC-008, K8S-SEC-088 | MODERATE |
| SC-7 [Low, Moderate, High] | K8S-SEC-002, K8S-SEC-011 | CRITICAL |
| SC-7(5) [Moderate, High] | K8S-SEC-011 | MODERATE |
| SC-8 [Moderate, High] | K8S-SEC-025 | IMPORTANT |
| SI-4 [Low, Moderate, High] | K8S-SEC-010 | CRITICAL |
| SI-7 [Moderate, High] | K8S-SEC-007, K8S-SEC-087, K8S-SEC-064, K8S-SEC-014 | IMPORTANT |
| SI-7(1) [Moderate, High] | K8S-SEC-007, K8S-SEC-014 | IMPORTANT |

### NSA/CISA

| Control | Findings | Severity |
|---------|----------|----------|
| Section 2 - RBAC: Avoid cluster-admin bindings | K8S-SEC-031 | CRITICAL |
| Section 2 - RBAC: Avoid wildcard permissions in roles | K8S-SEC-032 | IMPORTANT |
| Section 2 - RBAC: Prevent RBAC privilege escalation | K8S-SEC-016, K8S-SEC-033 | IMPORTANT |
| Section 2 - RBAC: Restrict namespace creation to administrators | K8S-SEC-100 | CRITICAL |
| Section 2 - RBAC: Restrict service account permissions | K8S-SEC-030 | CRITICAL |
| Section 3 - Pod Security: Configure resource limits | K8S-SEC-088 | INFO |
| Section 3 - Pod Security: Containers should not run as privileged | K8S-SEC-001 | CRITICAL |
| Section 3 - Pod Security: Containers should run as non-root user | K8S-SEC-004 | IMPORTANT |
| Section 3 - Pod Security: Drop all capabilities and add only those required | K8S-SEC-061 | CRITICAL |
| Section 3 - Pod Security: Enforce Pod Security Standards at namespace level | K8S-SEC-013 | IMPORTANT |
| Section 3 - Pod Security: Prevent privilege escalation | K8S-SEC-005 | IMPORTANT |
| Section 3 - Pod Security: Restrict host PID namespace sharing | K8S-SEC-003 | CRITICAL |
| Section 3 - Pod Security: Restrict host network namespace sharing | K8S-SEC-002 | CRITICAL |
| Section 3 - Pod Security: Restrict hostPath volume mounts | K8S-SEC-006 | CRITICAL |
| Section 3 - Pod Security: Set resource requests and limits | K8S-SEC-008 | MODERATE |
| Section 3 - Pod Security: Use restricted SCCs where possible | K8S-SEC-012 | CRITICAL |
| Section 4 - Image Security: Ensure images are pulled from trusted sources | K8S-SEC-014 | LOW |
| Section 4 - Image Security: Use image digests instead of tags | K8S-SEC-007 | IMPORTANT |
| Section 4 - RBAC: Restrict CronJob/Job creation to authorized service accounts | K8S-SEC-064 | IMPORTANT |
| Section 4 - RBAC: Restrict impersonation permissions | K8S-SEC-068 | CRITICAL |
| Section 4 - RBAC: Restrict webhook creation scope | K8S-SEC-087 | IMPORTANT |
| Section 5 - Secrets Management: Mount secrets as volumes, not env vars | K8S-SEC-009 | IMPORTANT |
| Section 5 - Secrets Management: Prevent secret leakage in logs | K8S-SEC-010 | CRITICAL |
| Section 6 - Network Separation: Encrypt all internal traffic | K8S-SEC-025 | IMPORTANT |
| Section 6 - Network Separation: Use NetworkPolicies to restrict traffic | K8S-SEC-011 | MODERATE |

### PCI DSS 4.0

| Control | Findings | Severity |
|---------|----------|----------|
| 1.2 - Network segmentation controls | K8S-SEC-011 | MODERATE |
| 1.3.1 - Restrict inbound traffic to CDE | K8S-SEC-002 | CRITICAL |
| 10.3 - Audit trail records | K8S-SEC-010 | CRITICAL |
| 11.4.5 - Segmentation validation | K8S-SEC-011 | MODERATE |
| 2.2.1 - Secure configuration standards | K8S-SEC-003, K8S-SEC-001, K8S-SEC-061, K8S-SEC-006, K8S-SEC-087, K8S-SEC-088 | CRITICAL |
| 3.4 - Render PAN unreadable | K8S-SEC-009, K8S-SEC-010 | CRITICAL |
| 7.1 - Restrict access by business need | K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030 | CRITICAL |
| 7.2 - Access control system | K8S-SEC-031 | CRITICAL |
| 8.6 - Authentication mechanisms | K8S-SEC-068 | CRITICAL |

### HIPAA

| Control | Findings | Severity |
|---------|----------|----------|
| 164.312(a)(1) - Access Control | K8S-SEC-003, K8S-SEC-001, K8S-SEC-061, K8S-SEC-006, K8S-SEC-031, K8S-SEC-100, K8S-SEC-030, K8S-SEC-087, K8S-SEC-088 | CRITICAL |
| 164.312(a)(2)(iv) - Encryption | K8S-SEC-009 | IMPORTANT |
| 164.312(b) - Audit Controls | K8S-SEC-010 | CRITICAL |
| 164.312(d) - Authentication | K8S-SEC-068 | CRITICAL |
| 164.312(e)(1) - Transmission Security | K8S-SEC-002, K8S-SEC-011 | CRITICAL |

### SOC 2

| Control | Findings | Severity |
|---------|----------|----------|
| CC6.1 - Logical Access | K8S-SEC-003, K8S-SEC-001, K8S-SEC-061, K8S-SEC-006, K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-087, K8S-SEC-088 | CRITICAL |
| CC6.3 - Role-Based Access | K8S-SEC-100, K8S-SEC-030 | CRITICAL |
| CC6.6 - System Boundaries | K8S-SEC-002, K8S-SEC-011 | CRITICAL |
| CC6.7 - Data Classification | K8S-SEC-009 | IMPORTANT |
| CC7.2 - Security Events | K8S-SEC-010 | CRITICAL |

## Verification Results

**8 CONFIRMED** | **153 POTENTIAL**

### Confirmed Findings

- **K8S-SEC-002** Uses HOST NETWORK - Pod can access host's network stack and sniff traffic — Pod confirmed hostNetwork=true at runtime
- **K8S-SEC-003** Uses HOST PID namespace - Can see and kill processes on the host — Pod confirmed hostPID=true at runtime
- **K8S-SEC-001** PRIVILEGED container - Has full access to host devices and can break container i — Container 'operator' confirmed privileged=true at runtime
- **K8S-SEC-061** Dangerous capability 'NET_RAW' added - Grants excessive privileges — Verified by active recon probe
- **K8S-SEC-061** Dangerous capability 'SYS_PTRACE' added - Grants excessive privileges — Verified by active recon probe
- **K8S-SEC-061** Dangerous capability 'SYS_ADMIN' added - Grants excessive privileges — Verified by active recon probe
- **K8S-SEC-025** Secret encryption at rest is not enabled -- secrets stored in plaintext in etcd  — Verified by active recon probe
- **K8S-SEC-025** Secret encryption at rest is not enabled -- secrets stored in plaintext in etcd  — Verified by active recon probe

## Attack Paths

### Container Escape via Privileged + Host Filesystem

**Risk:** Unknown  
**Impact:** Full node compromise — read /etc/shadow, write SSH keys, access kubelet credentials

```mermaid
graph LR
    S0["Compromise vuln-operator/vuln-operator-5..."]
    S1["Use privileged container access to bypas..."]
    S0 --> S1
    S2["Access host filesystem via mounted sensi..."]
    S1 --> S2
    S3[["Escape container: read host credentials,..."]]
    S2 --> S3
```

**Exploitation Steps:**

1. Compromise vuln-operator/vuln-operator-5478d59848-j8lj2 via application vulnerability or supply chain attack
2. Use privileged container access to bypass all security controls
3. Access host filesystem via mounted sensitive path
4. Escape container: read host credentials, install persistence, pivot to other nodes

### Network Sniffing via Host Network + Host PID

**Risk:** Unknown  
**Impact:** Network traffic interception, access to host services including kubelet API on localhost

```mermaid
graph LR
    S0["Compromise vuln-operator/vuln-operator-5..."]
    S1["Sniff network traffic on all host interf..."]
    S0 --> S1
    S2["Access kubelet API on localhost:10250 to..."]
    S1 --> S2
    S3[["Extract service account tokens from othe..."]]
    S2 --> S3
```

**Exploitation Steps:**

1. Compromise vuln-operator/vuln-operator-5478d59848-j8lj2 which has host network access
2. Sniff network traffic on all host interfaces
3. Access kubelet API on localhost:10250 to list/exec into other pods
4. Extract service account tokens from other pods on the node

### Network Sniffing via Host Network + Host PID

**Risk:** Unknown  
**Impact:** Network traffic interception, access to host services including kubelet API on localhost

```mermaid
graph LR
    S0["Compromise vuln-operator/vuln-operator-5..."]
    S1["Sniff network traffic on all host interf..."]
    S0 --> S1
    S2["Access kubelet API on localhost:10250 to..."]
    S1 --> S2
    S3[["Extract service account tokens from othe..."]]
    S2 --> S3
```

**Exploitation Steps:**

1. Compromise vuln-operator/vuln-operator-5478d59848-j8lj2 which has host network access
2. Sniff network traffic on all host interfaces
3. Access kubelet API on localhost:10250 to list/exec into other pods
4. Extract service account tokens from other pods on the node

### Cluster Admin Takeover

**Risk:** Unknown  
**Impact:** Full cluster admin access — create/delete any resource, access all secrets, modify RBAC

```mermaid
graph LR
    S0["Compromise pod using service account bou..."]
    S1["Use SA token for full cluster API access"]
    S0 --> S1
    S2["Create backdoor ClusterRoleBindings for ..."]
    S1 --> S2
    S3[["Access all secrets and workloads across ..."]]
    S2 --> S3
```

**Exploitation Steps:**

1. Compromise pod using service account bound to cluster-admin
2. Use SA token for full cluster API access
3. Create backdoor ClusterRoleBindings for persistence
4. Access all secrets and workloads across all namespaces

### Operator RBAC Manipulation

**Risk:** Unknown  
**Impact:** Operator SA can modify RBAC — create cluster-admin bindings for persistence

```mermaid
graph LR
    S0["Compromise operator pod or its service a..."]
    S1["Use RBAC manipulation permissions to cre..."]
    S0 --> S1
    S2["Grant cluster-admin to attacker-controll..."]
    S1 --> S2
    S3[["Maintain persistent cluster access indep..."]]
    S2 --> S3
```

**Exploitation Steps:**

1. Compromise operator pod or its service account token
2. Use RBAC manipulation permissions to create new ClusterRoleBindings
3. Grant cluster-admin to attacker-controlled service account
4. Maintain persistent cluster access independent of operator

### Privilege Escalation via Root + SA RBAC (namespace-level)

**Risk:** Unknown  
**Impact:** Root container compromise leads to credential theft via overpermissioned SA

```mermaid
graph LR
    S0["Exploit vulnerability in vuln-operator/*..."]
    S1["Use root access to read SA token from /v..."]
    S0 --> S1
    S2[["Leverage SA permissions to access secret..."]]
    S1 --> S2
```

**Exploitation Steps:**

1. Exploit vulnerability in vuln-operator/* running as root
2. Use root access to read SA token from /var/run/secrets
3. Leverage SA permissions to access secrets or escalate RBAC

### Privilege Escalation via Root + SA RBAC (namespace-level)

**Risk:** Unknown  
**Impact:** Root container compromise leads to credential theft via overpermissioned SA

```mermaid
graph LR
    S0["Exploit vulnerability in vuln-operator/*..."]
    S1["Use root access to read SA token from /v..."]
    S0 --> S1
    S2[["Leverage SA permissions to access secret..."]]
    S1 --> S2
```

**Exploitation Steps:**

1. Exploit vulnerability in vuln-operator/* running as root
2. Use root access to read SA token from /var/run/secrets
3. Leverage SA permissions to access secrets or escalate RBAC

## Investigation Hypotheses

The following attack scenarios were identified from scan findings, ranked by realistic impact.

### [INVESTIGATE FIRST] Container Escape to Node
**Impact:** CRITICAL -- chroot /host gives full root on the node, no exploit needed  
**Why:** A privileged container with host filesystem mounted at / can escape with a single command. This is the highest-reliability container escape -- it works 100% of the time and requires no kernel exploits or CVEs.

**Recommended actions:**

1. Call verify(findings_json) on the privileged and hostPath findings to confirm at runtime
2. Check if this pod is externally reachable (if so, it's a direct external -> node root path)

### [INVESTIGATE FIRST] RBAC Self-Escalation to Cluster Admin
**Impact:** CRITICAL -- SA can grant itself any permission including cluster-admin  
**Why:** A service account has bind, escalate, or impersonate verbs. It can create a ClusterRoleBinding granting itself cluster-admin. If any pod using this SA is compromised, the attacker immediately has full cluster control.

**Recommended actions:**

1. Call verify(findings_json) to confirm the escalation verbs are active
2. Check which pods mount this SA and whether any are externally reachable

### [HIGH VALUE] Network Sniffing via Host Network
**Impact:** HIGH -- intercept all traffic on the node including other pods' credentials  
**Why:** A pod with hostNetwork shares the node's network stack. An attacker can run tcpdump to capture all traffic from other pods on the same node, including unencrypted database connections, API tokens, and internal service calls.

**Recommended actions:**

1. Call verify(findings_json) to confirm hostNetwork is active at runtime
2. Check if the pod also has hostPID (enables reading /proc/*/environ for credentials)

### [WORTH TESTING] Secret Exfiltration via Egress
**Impact:** HIGH -- read cluster secrets and send them to an attacker-controlled server  
**Why:** An overpermissioned SA with no NetworkPolicies blocking egress can read secrets and exfiltrate them. No network segmentation means the attacker's traffic blends with legitimate outbound connections.

**Recommended actions:**

1. Call active_recon(namespace) to test actual egress capability and confirm no NetworkPolicies
2. Call verify(findings_json) on the SA permission findings

## Log Scan Results

| Pod | Matched Patterns |
|-----|------------------|
| `vuln-operator/vuln-operator-5478d59848-j8lj2` | 'AWS Access Key', 'Generic Password/Token' |
| `vuln-workloads/vuln-app` | 'AWS Access Key', 'Generic Password/Token' |

*Raw log data was not transmitted. Only pattern match metadata is included.*

## Evidence Trail

**16 CONFIRMED** | **44 POTENTIAL**

### verify

- 🔴 `2026-05-11T16:05:12Z` **pod spec check (K8S-SEC-002)**
  - Result: Pod confirmed hostNetwork=true at runtime
  - Finding: K8S-SEC-002

- 🔴 `2026-05-11T16:05:12Z` **pod spec check (K8S-SEC-003)**
  - Result: Pod confirmed hostPID=true at runtime
  - Finding: K8S-SEC-003

- 🔴 `2026-05-11T16:05:12Z` **pod spec check (K8S-SEC-001)**
  - Result: Container 'operator' confirmed privileged=true at runtime
  - Finding: K8S-SEC-001

- 🔴 `2026-05-11T16:05:12Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:05:12Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:05:12Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🟡 `2026-05-11T16:05:12Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:13Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:05:13Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:05:14Z` **pod spec check (K8S-SEC-001)**
  - Result: Pod not found or inaccessible
  - Finding: K8S-SEC-001

- 🟡 `2026-05-11T16:05:14Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:14Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:14Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:14Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:15Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🔴 `2026-05-11T16:05:15Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🟡 `2026-05-11T16:05:15Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:05:16Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:16Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:16Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🔴 `2026-05-11T16:05:16Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🟡 `2026-05-11T16:05:16Z` **oc auth can-i (K8S-SEC-033)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-033

- 🟡 `2026-05-11T16:05:17Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:17Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:17Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:17Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:18Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:18Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:18Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:19Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🔴 `2026-05-11T16:05:19Z` **pod spec check (K8S-SEC-002)**
  - Result: Pod confirmed hostNetwork=true at runtime
  - Finding: K8S-SEC-002

- 🔴 `2026-05-11T16:05:19Z` **pod spec check (K8S-SEC-003)**
  - Result: Pod confirmed hostPID=true at runtime
  - Finding: K8S-SEC-003

- 🔴 `2026-05-11T16:05:19Z` **pod spec check (K8S-SEC-001)**
  - Result: Container 'operator' confirmed privileged=true at runtime
  - Finding: K8S-SEC-001

- 🔴 `2026-05-11T16:05:19Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:05:19Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:05:19Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🟡 `2026-05-11T16:05:19Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:20Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:05:20Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:05:21Z` **pod spec check (K8S-SEC-001)**
  - Result: Pod not found or inaccessible
  - Finding: K8S-SEC-001

- 🟡 `2026-05-11T16:05:21Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:21Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:21Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:21Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:22Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🔴 `2026-05-11T16:05:22Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🟡 `2026-05-11T16:05:22Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:05:22Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:23Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:05:23Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🔴 `2026-05-11T16:05:23Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🟡 `2026-05-11T16:05:23Z` **oc auth can-i (K8S-SEC-033)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-033

- 🟡 `2026-05-11T16:05:23Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:24Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:24Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:24Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:25Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:25Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:25Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:05:26Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

## Appendix

### Disclaimer

*This assessment covers Kubernetes/OpenShift configuration, RBAC, network policies, pod security, operator exploitation, and persistence mechanisms. Exposed credentials and cloud service connections are identified but not validated against external services. Container image CVE scanning and runtime behavior monitoring require additional tools (Trivy, Falco).*
