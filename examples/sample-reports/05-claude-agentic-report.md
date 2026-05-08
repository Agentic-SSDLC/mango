# Operator Security Assessment: vuln-operator

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | kubectl-recon v1.1.0 (Claude Code MCP) |
| Platform | OpenShift (ROSA) 4.19.30 |
| Kubernetes Version | 1.32 |
| Nodes | 2 |
| Scope | Operator: vuln-operator |
| Namespaces Scanned | vuln-operator, vuln-workloads |

## Scope & Methodology

### Scope

This assessment targeted the vuln-operator deployment across namespaces vuln-operator and vuln-workloads on OpenShift (ROSA) 4.19.30. The managed control plane (AWS) means the API server and etcd are not in scope.

### Checks Performed

- Pod security configuration audit (40+ checks across 2 pods)
- RBAC analysis (cluster-admin bindings, wildcard roles, escalation verbs)
- NetworkPolicy coverage analysis
- OpenShift SCC usage analysis
- Pod log scanning for sensitive patterns (API keys, passwords, private keys)
- Cluster event analysis
- Operator discovery and blast radius assessment (RBAC graph, CRD ownership, webhooks, supply chain)
- CRD schema analysis for exploitable fields
- Attack path correlation (7 paths identified)

### Not Tested

- Container image CVE scanning (requires Trivy/Grype)
- Runtime behavior monitoring (requires Falco/auditd)
- Service mesh sidecar bypass testing
- mTLS enforcement verification
- Active recon (ephemeral pod deployment) was not run in this session

## Executive Summary

**Overall Risk Level: Critical**

**Business Impact:** Compromise gives access to application databases and stored credentials (operator has cluster-admin privileges)

The vuln-operator presents a **critical** security risk. 93 findings were identified: 12 CRITICAL, 41 HIGH, 22 MEDIUM, 17 LOW, 1 INFO.

| Severity | Count |
|----------|-------|
| CRITICAL | 12 |
| HIGH | 41 |
| MEDIUM | 22 |
| LOW | 17 |

The operator runs with every host-level privilege simultaneously (privileged, hostNetwork, hostPID, root filesystem mounts) and its service account has cluster-admin. This combination eliminates all container isolation and gives an attacker who compromises the operator pod full control of every node and all cluster resources.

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

The operator pod runs with `privileged: true`, `hostNetwork: true`, `hostPID: true`, `runAsUser: 0`, and mounts the entire host filesystem at `/host` and `/host-etc`. There is zero isolation between this container and the underlying node.

**Attack Scenario:**
1. Gain execution in the operator pod
2. `chroot /host` for a root shell on the node
3. Read kubelet credentials, pivot to other nodes
4. Sniff all node traffic via hostNetwork

**Compliance:** CIS 5.2.1, 5.2.2, 5.2.4 | NIST AC-6, SC-39, SC-7 | FedRAMP AC-6 [Moderate, High]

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

The operator SA has cluster-admin via ClusterRoleBinding plus a custom ClusterRole granting wildcard access. Also has explicit `create`, `bind`, and `escalate` on ClusterRoles and ClusterRoleBindings.

**Remediation:** Replace cluster-admin with a scoped ClusterRole granting only the specific verbs and resources the operator needs.

### 3. Exploitable CRD Schema

| Field | Value |
|-------|-------|
| Severity | CRITICAL |
| Rules | K8S-SEC-040, K8S-SEC-041, K8S-SEC-042, K8S-SEC-043 |
| Resource | `vulnapps.vuln.example.com` (VulnApp CRD) |

The VulnApp CRD accepts `privileged`, `command`, `image`, and `hostPath` fields without webhook validation. Any SA that can create VulnApps can escalate to node access through the operator.

### 4. Credentials in Pod Logs

| Field | Value |
|-------|-------|
| Severity | CRITICAL |
| Rule | K8S-SEC-010 |
| Resources | `vuln-operator/vuln-operator-*`, `vuln-workloads/vuln-app` |

AWS access keys and plaintext passwords detected in pod logs.

**Remediation:** Rotate credentials immediately. Use Kubernetes Secrets with secretKeyRef instead of logging credentials.

### 5. No Network Segmentation

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Rule | K8S-SEC-011 |
| Resources | Namespaces `vuln-operator`, `vuln-workloads` |

Neither namespace has NetworkPolicies. The externally exposed vuln-app can reach the operator pod directly.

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
8. **Add resource limits** -- Prevent DoS via resource exhaustion [K8S-SEC-008]
9. **Add liveness/readiness probes** -- Enable automatic recovery

## Attack Paths

### AP-001 [CRITICAL] Container Escape via Privileged + Host Filesystem

Entry: `vuln-operator/vuln-operator-545554fcdc-6ddgq`

1. Compromise operator pod (credential theft from logs, application vulnerability)
2. Privileged container grants full device access
3. Host filesystem at `/host` -- `chroot /host` for node shell
4. Read kubelet credentials, pivot to all nodes

### AP-004 [CRITICAL] Cluster Admin Takeover

1. Obtain vuln-operator-sa token
2. Token has cluster-admin via ClusterRoleBinding
3. Create/modify any resource in any namespace
4. Establish persistence via new ClusterRoleBindings

### AP-007 [CRITICAL] Operator RBAC Manipulation

SA has `create`, `bind`, `escalate` on ClusterRoles -- can grant cluster-admin to any SA independently of the existing binding.

## Evidence Trail

| Status | Count |
|--------|-------|
| CONFIRMED | 3 |
| POTENTIAL | 90 |

Findings verified via `oc auth can-i` and pod spec checks. 3 CRITICAL findings confirmed at runtime (privileged container, hostNetwork, hostPID).

## Appendix

### Not Tested

- Active recon (ephemeral pod deployment) -- use `--active-recon` or MCP `active_recon()` to enable
- Container image CVE scanning -- use Trivy: `trivy image alpine:latest`
- Runtime behavior monitoring -- use Falco or OpenShift audit logging

### Disclaimer

*This analysis is based on pod configuration data and cluster state. Runtime behavior analysis and CVE scanning require additional tools.*

---

*Generated via kubectl-recon MCP plugin with Claude Code on OpenShift (ROSA) 4.19.30.*
