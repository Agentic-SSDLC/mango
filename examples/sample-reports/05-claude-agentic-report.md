# Operator Security Assessment: vuln-operator

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | kubectl-recon v1.1.0 (Claude Code MCP) |
| Platform | OpenShift (ROSA) 4.19.30 |
| Kubernetes Version | 1.32 |
| Nodes | 2 |
| Scope | Operator: vuln-operator |
| Namespaces Scanned | 2 |
| Total Findings | 93 |

## Scope & Methodology

### Scope

This assessment targeted the vuln-operator deployment across namespaces vuln-operator and vuln-workloads on OpenShift (ROSA) 4.19.30. The managed control plane (AWS) means the API server and etcd are not in scope.

### Checks Performed

- Pod security configuration audit (40+ checks across 2 pods)
- RBAC analysis (cluster-admin bindings, wildcard roles, escalation verbs)
- NetworkPolicy coverage analysis
- OpenShift SCC usage analysis
- Pod log scanning for sensitive patterns (API keys, passwords, private keys)
- Operator discovery and blast radius assessment
- CRD schema analysis for exploitable fields
- Attack path correlation (7 paths identified)

### Not Tested

- Container image CVE scanning (requires Trivy/Grype)
- Runtime behavior monitoring (requires Falco/auditd)
- mTLS strict enforcement verification (requires service mesh configuration review)
- Active recon was not run in this session — use `active_recon()` to enable

## Executive Summary

**Overall Risk Level: Critical**

**Business Impact:** Compromise gives access to application databases and stored credentials (operator has cluster-admin privileges)

The vuln-operator presents a **critical** security risk with **93 findings** (12 CRITICAL, 41 HIGH, 22 MEDIUM, 17 LOW). The operator runs with every host-level privilege simultaneously and its service account has cluster-admin — the combination eliminates all container isolation and gives full cluster control to any attacker who compromises the operator pod.

| Severity | Count |
|----------|-------|
| CRITICAL | 12 |
| HIGH | 41 |
| MEDIUM | 22 |
| LOW | 17 |
| INFO | 1 |

**Key findings requiring immediate attention:**

- **CRITICAL** -- Privileged container with full host access (operator pod)
- **CRITICAL** -- Cluster-admin service account binding
- **CRITICAL** -- Exploitable CRD schema (privileged, hostPath, command, image fields)
- **CRITICAL** -- Credentials leaked in pod logs (AWS keys, passwords)
- **HIGH** -- No network segmentation (both namespaces lack NetworkPolicies)

## Detailed Findings

### 1. Privileged Container with Full Host Access

| Field | Value |
|-------|-------|
| Severity | CRITICAL |
| Rules | K8S-SEC-001, K8S-SEC-002, K8S-SEC-003, K8S-SEC-006 |
| Resource | `vuln-operator/vuln-operator-545554fcdc-6ddgq` |

The operator pod runs with `privileged: true`, `hostNetwork: true`, `hostPID: true`, `runAsUser: 0`, and mounts the entire host filesystem. There is zero isolation between this container and the node.

**Attack Scenario:**
1. Gain execution in the operator pod (credential theft from logs, application vulnerability)
2. `chroot /host` for a root shell on the node
3. Read kubelet credentials, pivot to other nodes
4. Sniff all node traffic via hostNetwork

**Compliance:** CIS 5.2.1 | NIST AC-6(9) [Moderate, High] | FedRAMP AC-6

**Remediation:**
```yaml
spec:
  template:
    spec:
      containers:
      - name: operator
        securityContext:
          privileged: false
          runAsNonRoot: true
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities:
            drop: ["ALL"]
```

### 2. Cluster-Admin Service Account

| Field | Value |
|-------|-------|
| Severity | CRITICAL |
| Rules | K8S-SEC-031, K8S-SEC-030 |
| Resource | `vuln-operator-sa` bound to `cluster-admin` |

The operator SA has cluster-admin plus explicit `create`, `bind`, and `escalate` on ClusterRoles and ClusterRoleBindings — enabling both immediate and persistent full cluster control.

### 3. Exploitable CRD Schema

| Field | Value |
|-------|-------|
| Severity | CRITICAL |
| Rules | K8S-SEC-040 through K8S-SEC-044 |
| Resource | `vulnapps.vuln.example.com` (VulnApp CRD) |

The VulnApp CRD accepts `privileged`, `command`, `image`, `hostPath`, and `serviceAccountName` fields without webhook validation. Any SA that can create VulnApps can escalate to node access through the operator's cluster-admin reconciliation.

### 4. Credentials in Pod Logs

| Field | Value |
|-------|-------|
| Severity | CRITICAL |
| Rule | K8S-SEC-010 |
| Resources | `vuln-operator/vuln-operator-*`, `vuln-workloads/vuln-app` |

AWS access keys (`AKIA...`) and plaintext passwords detected in pod logs. Any user with `pods/log` read access can harvest these credentials.

### 5. No Network Segmentation

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Rule | K8S-SEC-011 |
| Resources | Namespaces `vuln-operator`, `vuln-workloads` |

Neither namespace has NetworkPolicies. The externally exposed vuln-app can reach the operator pod directly, creating a clear initial access to cluster compromise path.

## Remediation Roadmap

### Immediate (Critical Risk)

1. **Remove cluster-admin from operator SA** -- Replace with scoped ClusterRole [K8S-SEC-031]
2. **Remove privileged container settings** -- Drop hostNetwork, hostPID, hostPath, privileged [K8S-SEC-001/002/003/006]
3. **Rotate exposed credentials** -- AWS keys and passwords in pod logs [K8S-SEC-010]

### Short-Term (High Risk)

4. **Add admission webhook for VulnApp CRD** -- Block privileged/hostPath/command fields [K8S-SEC-040/043]
5. **Deploy default-deny NetworkPolicies** -- Both operator namespaces [K8S-SEC-011]
6. **Remove sensitive environment variables** -- Use Secrets instead of plain values [K8S-SEC-009]

### Medium-Term (Hardening)

7. **Pin container images by digest** -- Prevent tag overwrite [K8S-SEC-007]
8. **Add resource limits and probes** -- Prevent DoS, enable auto-recovery [K8S-SEC-008]

## Compliance Mapping

### CIS Kubernetes Benchmark

| Control | Findings | Severity |
|---------|----------|----------|
| 5.1.1 - cluster-admin role usage | K8S-SEC-030 | CRITICAL |
| 5.2.1 - Privileged containers | K8S-SEC-001 | CRITICAL |
| 5.2.2 - hostPID containers | K8S-SEC-003 | CRITICAL |
| 5.2.4 - hostNetwork containers | K8S-SEC-002 | CRITICAL |
| 5.2.5 - allowPrivilegeEscalation | K8S-SEC-005 | HIGH |
| 5.2.6 - Root containers | K8S-SEC-004 | HIGH |

### NIST 800-53

| Control | Findings | Severity |
|---------|----------|----------|
| AC-6 - Least Privilege | K8S-SEC-003, K8S-SEC-030, K8S-SEC-004, K8S-SEC-005, K8S-SEC-016 | CRITICAL |
| SC-7 - Boundary Protection | K8S-SEC-002, K8S-SEC-011 | CRITICAL |
| SC-39 - Process Isolation | K8S-SEC-001, K8S-SEC-003 | CRITICAL |
| CM-7 - Least Functionality | K8S-SEC-001 | CRITICAL |
| SC-4 - Shared Resources | K8S-SEC-006 | CRITICAL |

### FedRAMP

| Control | Findings | Severity |
|---------|----------|----------|
| AC-6 [Moderate, High] | K8S-SEC-001, K8S-SEC-003, K8S-SEC-004, K8S-SEC-005 | CRITICAL |
| SC-7 [Low, Moderate, High] | K8S-SEC-002, K8S-SEC-011 | CRITICAL |
| CM-7 [Moderate, High] | K8S-SEC-001 | CRITICAL |

## Attack Paths

### AP-001 [CRITICAL] Container Escape via Privileged + Host Filesystem

1. Compromise operator pod via credential theft from logs
2. Privileged container grants full device access
3. Host filesystem at `/host` -- `chroot /host` for node shell
4. Read kubelet credentials, pivot to all nodes

### AP-004 [CRITICAL] Cluster Admin Takeover

1. Obtain vuln-operator-sa token (mounted in operator pod)
2. Token has cluster-admin via ClusterRoleBinding
3. Create/modify any resource in any namespace
4. Establish persistence via new ClusterRoleBindings

## Evidence Trail

| Status | Count |
|--------|-------|
| CONFIRMED | 3 |
| POTENTIAL | 90 |

3 CRITICAL findings confirmed at runtime via pod spec checks (privileged, hostNetwork, hostPID).

## Appendix

### Disclaimer

*This assessment covers Kubernetes/OpenShift configuration, RBAC, network policies, pod security, operator exploitation, and persistence mechanisms. Exposed credentials and cloud service connections are identified but not validated against external services. Container image CVE scanning and runtime behavior monitoring require additional tools (Trivy, Falco).*

---

*Generated via kubectl-recon MCP plugin with Claude Code on OpenShift (ROSA) 4.19.30.*
