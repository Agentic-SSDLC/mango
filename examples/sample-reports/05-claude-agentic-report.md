# Operator Security Assessment: vuln-operator

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | kubectl-recon v1.1.0 (Claude Code MCP) |
| Platform | OpenShift 4.19.30 |
| Kubernetes Version | 1.32 |
| Nodes | 2 |
| Scope | Operator: vuln-operator |
| Namespaces Scanned | vuln-operator, vuln-workloads |

## Operator Access Map

| Property | Value |
|----------|-------|
| Operator | vuln-operator |
| Deployment | vuln-operator |
| Namespace | vuln-operator |
| ServiceAccount | vuln-operator-sa |
| Image | `alpine:latest` |
| Blast Radius | **CRITICAL** |

### Namespace Access

| Namespace | Access |
|-----------|--------|
| [cluster-wide] | ClusterRoleBinding to cluster-admin |
| vuln-operator | Operator home namespace |
| vuln-workloads | via RoleBinding vuln-operator-workloads |

### CRDs Owned

| CRD | Kind | Scope |
|-----|------|-------|
| vulnapps.vuln.example.com | VulnApp | Namespaced |

### Webhooks

None registered. The VulnApp CRD has no admission webhook — any user with create permissions can submit arbitrary field values without validation.

## Executive Summary

The vuln-operator presents a **CRITICAL** security risk. It is a fully privileged operator with cluster-admin access, running with host-level access that eliminates all container isolation. The operator's CRD allows arbitrary privilege escalation through unvalidated fields, and the operator's service account token can be leveraged to compromise the entire cluster.

**93 findings** were identified: 12 CRITICAL, 41 HIGH, 22 MEDIUM, 17 LOW, 1 INFO. **7 attack paths** chain these findings into exploitation sequences.

### Immediate Risks

1. **Complete cluster compromise via operator pod** — The operator runs privileged with hostNetwork, hostPID, and root filesystem mounts. Compromising this pod means owning every node.
2. **CRD privilege escalation** — The VulnApp CRD accepts `privileged: true`, arbitrary `command`, `image`, and `hostPath` fields. No webhook validates these. Any SA that can create VulnApps can escalate to node-level access.
3. **Credential leakage** — AWS access keys and passwords are present in operator pod logs. These are harvestable by anyone with pod log read access.
4. **No network segmentation** — Neither namespace has NetworkPolicies. All pods can communicate freely, enabling lateral movement after initial compromise.

## Attack Paths

### AP-001 [CRITICAL] Container Escape via Privileged + Host Filesystem

**Entry:** `vuln-operator/vuln-operator-545554fcdc-6ddgq`

| Step | Action | Finding |
|------|--------|---------|
| 1 | Compromise operator pod (application vulnerability, supply chain, or log credential theft) | K8S-SEC-010 |
| 2 | Privileged container grants full device access — bypass all seccomp/AppArmor/SELinux | K8S-SEC-001 |
| 3 | Host filesystem mounted at `/host` — `chroot /host` for full node shell | K8S-SEC-006 |
| 4 | Read kubelet credentials, pivot to other nodes, access all pods on the node | — |

**Impact:** Full node compromise. With hostNetwork, the attacker can also sniff all node traffic.

**Remediation:** Remove `privileged: true`, all `hostPath` mounts, `hostNetwork`, and `hostPID`. The operator should not require any of these for its reconciliation logic.

### AP-004 [CRITICAL] Cluster Admin Takeover

**Entry:** Any pod in vuln-operator namespace

| Step | Action | Finding |
|------|--------|---------|
| 1 | Obtain vuln-operator-sa token (mounted in operator pod, or via pod exec) | K8S-SEC-030 |
| 2 | Token has cluster-admin via ClusterRoleBinding | K8S-SEC-031 |
| 3 | Create/modify any resource in any namespace | — |
| 4 | Establish persistence via new ClusterRoleBindings, backdoor webhooks, or modified Subscriptions | — |

**Impact:** Full cluster administrative control with persistence.

### AP-007 [CRITICAL] Operator RBAC Manipulation

The operator SA has explicit `create`, `bind`, and `escalate` on ClusterRoles and ClusterRoleBindings. An attacker with the operator token can grant cluster-admin to any service account — and this permission is independent of the cluster-admin binding (it would survive if cluster-admin were revoked).

### AP-005/006 [HIGH] Privilege Escalation via Root + SA RBAC

Both namespaces contain pods running as root with overpermissioned service accounts. In `vuln-workloads`, the vuln-app pod is externally exposed via Route, making it a viable entry point for initial access.

## Critical Findings

### 1. Privileged Container with Full Host Access

| Field | Value |
|-------|-------|
| Severity | CRITICAL |
| Rules | K8S-SEC-001, K8S-SEC-002, K8S-SEC-003, K8S-SEC-006 |
| Resource | `vuln-operator/vuln-operator-545554fcdc-6ddgq` |
| Status | CONFIRMED via pod spec |

The operator pod runs with every host-level privilege simultaneously:
- `privileged: true` — full device access, bypass all LSM
- `hostNetwork: true` — share node's network namespace, sniff traffic
- `hostPID: true` — see and signal all host processes
- `hostPath: /` mounted at `/host` — read/write entire node filesystem
- `hostPath: /etc` mounted at `/host-etc` — modify node configuration
- `runAsUser: 0` — root inside the container

This is the maximum possible attack surface for a container. There is no isolation boundary between this pod and the underlying node.

**Compliance:**
- CIS Kubernetes Benchmark: 5.2.1, 5.2.2, 5.2.4 — Minimize privileged, hostPID, hostNetwork containers
- NIST 800-53: AC-6 (Least Privilege), SC-39 (Process Isolation), SC-7 (Boundary Protection)
- FedRAMP: AC-6 [Moderate, High], SC-7 [Low, Moderate, High]

**Remediation:**
```yaml
spec:
  template:
    spec:
      # Remove: hostNetwork: true
      # Remove: hostPID: true
      containers:
      - name: operator
        securityContext:
          privileged: false
          runAsNonRoot: true
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities:
            drop: ["ALL"]
        # Remove all hostPath volumeMounts
```

### 2. Cluster-Admin Service Account

| Field | Value |
|-------|-------|
| Severity | CRITICAL |
| Rules | K8S-SEC-031, K8S-SEC-030 |
| Resource | `vuln-operator-sa` in namespace `vuln-operator` |

The operator SA is bound to `cluster-admin` via ClusterRoleBinding `vuln-operator-admin`. It also has a custom ClusterRole `vuln-operator-role` granting wildcard (`*`) access to all resources — making the custom role redundant with cluster-admin but doubling the attack surface.

The SA additionally has explicit `create`, `bind`, and `escalate` verbs on ClusterRoles and ClusterRoleBindings, enabling RBAC manipulation even if cluster-admin were somehow scoped down.

**Remediation:** Replace cluster-admin with a scoped ClusterRole that grants only the specific resources and verbs the operator needs (VulnApp CRs, Deployments, Services in specific namespaces). Remove the `escalate` and `bind` verbs entirely.

### 3. Exploitable CRD Schema (VulnApp)

| Field | Value |
|-------|-------|
| Severity | CRITICAL |
| Rules | K8S-SEC-040, K8S-SEC-041, K8S-SEC-042, K8S-SEC-043 |
| Resource | `vulnapps.vuln.example.com` CRD |

The VulnApp CRD schema contains fields that directly control pod security:

| Field | Risk | Impact |
|-------|------|--------|
| `spec.privileged` | Privilege escalation | Operator creates privileged pod |
| `spec.command` | Command injection | Arbitrary command execution via operator |
| `spec.image` | Image injection | Supply chain attack via operator |
| `spec.hostPath` | Host filesystem access | Node compromise via operator |

No admission webhook validates these fields. Any service account that can create VulnApp CRs can escalate privileges through the operator — the operator acts with cluster-admin when reconciling.

**Existing exploit:** `VulnApp/escalation-demo` in `vuln-workloads` already uses `privileged: true` and `hostPath: /`.

**Remediation:** Deploy a ValidatingWebhookConfiguration that rejects VulnApp CRs with `privileged: true`, `hostPath` values pointing to sensitive paths, and restricts `image` to approved registries.

### 4. Credentials in Pod Logs

| Field | Value |
|-------|-------|
| Severity | CRITICAL |
| Rule | K8S-SEC-010 |
| Resources | `vuln-operator/vuln-operator-*`, `vuln-workloads/vuln-app` |

AWS access keys (`AKIA...`) and plaintext passwords detected in pod logs. Any user with `pods/log` read access in these namespaces can harvest these credentials.

**Remediation:** Rotate the exposed credentials immediately. Modify the application to use mounted Secrets or environment variables from SecretKeyRef instead of logging credentials. Add log scrubbing or structured logging that filters sensitive fields.

### 5. No Network Segmentation

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Rule | K8S-SEC-011 |
| Resources | Namespaces `vuln-operator`, `vuln-workloads` |

Neither namespace has any NetworkPolicy. All pods can communicate with all other pods across the cluster. Combined with the externally exposed vuln-app Route, an attacker who compromises vuln-app can directly reach the operator pod.

**Remediation:**
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: vuln-operator
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
```

### 6. Externally Exposed Application

| Field | Value |
|-------|-------|
| Severity | HIGH |
| Resources | Route `vuln-app` (HTTP), NodePort service `vuln-app:31852` |
| URL | `http://vuln-app-vuln-workloads.apps.rosa.gs95e-gs297-x9p.24iw.p3.openshiftapps.com` |

The vuln-app is exposed via both an unencrypted HTTP Route and a NodePort service. This provides an external entry point into the cluster. Combined with the lack of network policies, compromising this application provides a direct path to the operator namespace.

**Remediation:** Enable TLS termination on the Route. Remove the NodePort service unless required. Add NetworkPolicies to restrict which pods vuln-app can communicate with.

## Investigation Hypotheses

Based on the findings, the following hypotheses should be tested in subsequent sessions:

| Priority | Hypothesis | Test Action |
|----------|-----------|-------------|
| 1 | **Container escape is trivially exploitable** | Exec into operator pod, `chroot /host`, verify node access |
| 2 | **VulnApp CR creates privileged pods without validation** | Create test VulnApp with `privileged: true`, observe operator reconciliation |
| 3 | **Exposed vuln-app is exploitable for initial access** | Test the Route endpoint for application vulnerabilities |
| 4 | **Log credentials are valid and provide cloud access** | Test the AWS key (`AKIA...`) against AWS APIs |
| 5 | **Cross-namespace lateral movement is unrestricted** | From vuln-workloads, attempt to reach vuln-operator services |
| 6 | **Operator SA token can create persistent backdoor** | Use `oc auth can-i` to verify ClusterRoleBinding creation |

## Methodology

This assessment used kubectl-recon's MCP integration with Claude Code. The workflow:

1. **`analyze(operator_name='vuln-operator')`** — Full scan across both namespaces with compliance context, attack paths, and hypotheses
2. **Finding review** — Identified 12 CRITICAL findings concentrated on the operator pod and its CRD
3. **Attack path analysis** — 7 attack paths identified, 3 rated CRITICAL
4. **Hypothesis generation** — 6 investigation hypotheses ranked by exploitability

### What Was Not Tested

- Active recon (ephemeral pod deployment) was not run in this session
- Exploit demonstration (`prove_exploit`) was not executed
- Webhook effectiveness was not tested (no webhooks exist)
- External credential validation was not performed

These should be addressed in follow-up sessions using `--save-engagement --resume` for continuity.

## Compliance Summary

| Framework | Controls Violated |
|-----------|------------------|
| NIST 800-53 | AC-3, AC-4, AC-6, CM-7, SC-4, SC-7, SC-39 |
| FedRAMP | AC-3 [L/M/H], AC-6 [M/H], SC-7 [L/M/H], CM-7 [M/H] |
| CIS Benchmark | 5.2.1, 5.2.2, 5.2.4, 5.2.6 |
| NSA/CISA | Pod Security (privileged, hostNetwork, hostPID, hostPath) |

---

*Generated via kubectl-recon MCP plugin with Claude Code. Assessment based on static configuration analysis and RBAC tracing — no active exploitation was performed in this session.*
