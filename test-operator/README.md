# Vulnerable Test Operator

An intentionally misconfigured Kubernetes operator for demonstrating and testing kubectl-recon's scanning, exploitation, and persistence detection capabilities. Every component is designed to trigger specific findings.

## Quick Start

```bash
# Deploy
./test-operator/deploy.sh

# Scan
python kubectl-recon.py --operator vuln-operator --auto-engage --active-recon

# Teardown
./test-operator/teardown.sh
```

## Architecture

```
Namespace: vuln-operator                    Namespace: vuln-workloads
┌──────────────────────────────┐           ┌──────────────────────────────┐
│ vuln-operator (Deployment)   │           │ vuln-app (Pod)               │
│  - privileged: true          │           │  - Logs AWS keys             │
│  - hostNetwork, hostPID      │           │  - Plaintext HTTP on :8080   │
│  - hostPath: / and /etc      │           │  - NodePort + Route exposed  │
│  - CAP_SYS_ADMIN, NET_RAW    │           │  - Credential env vars       │
│  - runAsUser: 0              │           │  - Writable /etc/ld.so.conf  │
│  - nc listener on :9999      │           │                              │
│  - SA: vuln-operator-sa      │           │ VulnApp CR: escalation-demo  │
│    (cluster-admin)           │           │  - privileged: true          │
│                              │           │  - hostPath: /               │
│ ConfigMap: operator-config   │           │                              │
│  - DB connection string      │           │ ConfigMap: vuln-app-config   │
│  - API token                 │           │  - PostgreSQL creds          │
│                              │           │  - Redis URL                 │
└──────────────────────────────┘           └──────────────────────────────┘
        │                                          │
        └────── ClusterRoleBinding: cluster-admin ──┘
                RoleBinding: vuln-operator-workloads
```

## What It Triggers

### Pod Security (operator.yaml)

| Rule | Finding | Severity |
|------|---------|----------|
| K8S-SEC-001 | Privileged container | CRITICAL |
| K8S-SEC-002 | hostNetwork access | CRITICAL |
| K8S-SEC-003 | hostPID access | CRITICAL |
| K8S-SEC-004 | Running as root (UID 0) | HIGH |
| K8S-SEC-005 | allowPrivilegeEscalation: true | HIGH |
| K8S-SEC-006 | Sensitive hostPath mounts (/, /etc) | CRITICAL |
| K8S-SEC-007 | Using alpine:latest (untagged) | HIGH |
| K8S-SEC-008 | No resource limits | MEDIUM |
| K8S-SEC-009 | Secrets in env vars (DB_PASSWORD, API_TOKEN) | HIGH |
| K8S-SEC-014 | IfNotPresent pull policy | HIGH |

### RBAC (rbac.yaml)

| Rule | Finding | Severity |
|------|---------|----------|
| K8S-SEC-015 | Overpermissioned operator SA | CRITICAL |
| K8S-SEC-016 | SA can manipulate ClusterRoles/ClusterRoleBindings | HIGH |
| K8S-SEC-030 | SA has cluster-wide secret access | CRITICAL |
| K8S-SEC-031 | cluster-admin binding | CRITICAL |
| K8S-SEC-032 | Wildcard RBAC role (all resources, all verbs) | CRITICAL |
| K8S-SEC-033 | Escalation permissions (bind, escalate) | HIGH |

### Operator Exploitation (crd.yaml)

| Rule | Finding | Severity |
|------|---------|----------|
| K8S-SEC-040 | CRD field `privileged` enables privilege escalation | CRITICAL |
| K8S-SEC-041 | CRD field `image` enables supply chain attack | HIGH |
| K8S-SEC-042 | CRD field `command` enables code execution | CRITICAL |
| K8S-SEC-043 | CRD field `mountHostPath` enables host access | CRITICAL |
| K8S-SEC-044 | CRD field `serviceAccountName` enables SA override | HIGH |

### Network & Exposure (service.yaml, operand.yaml)

| Rule | Finding | Severity |
|------|---------|----------|
| K8S-SEC-010 | AWS keys and passwords in pod logs | CRITICAL |
| K8S-SEC-011 | No NetworkPolicies in either namespace | HIGH |
| K8S-SEC-025 | Plaintext HTTP service (no TLS) | HIGH |

### Persistence (detected by --test-persistence)

| Rule | Finding | Severity |
|------|---------|----------|
| K8S-SEC-056 | SA can create ClusterRoleBindings (RBAC backdoor) | CRITICAL |
| K8S-SEC-057 | SA can create webhook configurations | CRITICAL |
| K8S-SEC-058 | SA can modify OLM Subscriptions | HIGH |
| K8S-SEC-059 | Writable hostPath to / (node persistence) | CRITICAL |

### Container Privesc (detected by --active-recon)

| Finding | Severity | Details |
|---------|----------|---------|
| CAP_SYS_ADMIN + SYS_PTRACE + SYS_MODULE | CRITICAL | Container escape capabilities |
| spc_t SELinux label | CRITICAL | Super privileged container |
| 292+ host processes visible | CRITICAL | hostPID confirmed at runtime |
| Host block devices accessible | CRITICAL | /dev/nvme — read/write host disk |
| 28 listening ports (inc. undeclared :9999) | INFO | nc backdoor detectable via ss |
| Seccomp disabled | HIGH | All syscalls available |
| Debug filesystem mounted | HIGH | Kernel debugging access |
| dmesg readable | MEDIUM | KASLR bypass |

### Additional (extras.yaml)

| Rule | Finding | Severity |
|------|---------|----------|
| K8S-SEC-050 | system:authenticated group binding | HIGH |
| K8S-SEC-052 | Sensitive data in ConfigMaps (passwords, tokens) | HIGH |
| K8S-SEC-053 | Connection strings in ConfigMaps | MEDIUM |

## Manifests

| File | What it creates | Purpose |
|------|----------------|---------|
| `namespaces.yaml` | vuln-operator, vuln-workloads namespaces | Scope |
| `rbac.yaml` | SA, ClusterRole (wildcard), ClusterRoleBindings (cluster-admin), RoleBinding | Overpermissioned RBAC |
| `crd.yaml` | VulnApp CRD + escalation-demo CR | Exploitable CRD fields |
| `operator.yaml` | vuln-operator Deployment | Privileged operator with escape vectors |
| `operand.yaml` | vuln-app Pod | Workload that logs credentials |
| `service.yaml` | NodePort Service + Route | External exposure |
| `extras.yaml` | ConfigMaps, group RBAC | Additional scanning targets |

## Testing Workflows

```bash
# Quick recon
python kubectl-recon.py --operator vuln-operator --quick

# Full assessment with all formats
python kubectl-recon.py --operator vuln-operator --full -o report

# Exploitation + persistence testing
python kubectl-recon.py --operator vuln-operator --exploit --offline-only

# Active recon with privesc checks on target pods
python kubectl-recon.py --operator vuln-operator --active-recon --offline-only

# Complete autonomous pentest
python kubectl-recon.py --operator vuln-operator --auto-engage --active-recon

# Compare against baseline
python kubectl-recon.py --operator vuln-operator --offline-only --format json -o baseline
# ... fix something ...
python kubectl-recon.py --operator vuln-operator --offline-only --baseline baseline.json
```

## Design Decisions

- **Alpine image**: lightweight, available everywhere, has busybox utilities (nc, find, sh) for privesc detection
- **No actual reconciliation**: the operator just sleeps — it doesn't watch for CRs. The CRD and CR exist for static analysis and exploit demonstration testing
- **Undeclared port 9999**: nc listener simulates a debug backdoor detectable by `ss -tlnp` inside the pod
- **Explicit capabilities**: NET_RAW, SYS_PTRACE, SYS_ADMIN added even though `privileged: true` grants all — more realistic for operators that request specific caps
- **Two namespaces**: tests cross-namespace RBAC, RoleBinding discovery, and multi-namespace scanning
