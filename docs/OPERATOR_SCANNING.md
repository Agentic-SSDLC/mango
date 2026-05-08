# Operator Scanning

Scan an operator by name instead of namespace. The tool discovers every namespace the operator touches and scans across all of them.

## Usage

```bash
# List available operators
oc recon --list-operators
oc recon --list-operators -n openshift-monitoring

# Scan an operator
oc recon --operator cluster-monitoring-operator -o report --format all

# Operator recon — attack surface across all namespaces
oc recon --operator cluster-monitoring-operator --target-brief -o recon.md

# With verification and attack paths
oc recon --operator cluster-monitoring-operator --verify --attack-paths --format json
```

## What Gets Discovered

### 1. Deployment & ServiceAccount

Finds the operator's Deployment by exact name, `app.kubernetes.io/name` label, or substring match. Extracts the ServiceAccount and container image.

### 2. RBAC Graph

Traces the full RBAC graph for the operator's ServiceAccount:

- **ClusterRoleBindings** — what cluster-wide access the SA has
- **RoleBindings** — per-namespace access (identifies all namespaces the operator can reach)
- **Dangerous permissions** — flags secrets access, RBAC manipulation, wildcards, pod exec, SCC management

### 3. CRDs

Discovers Custom Resource Definitions the operator owns:
- Via OLM ClusterServiceVersion `spec.customresourcedefinitions.owned` (OpenShift)
- Via CRD label heuristics (vanilla Kubernetes fallback)

### 4. Webhooks

Identifies ValidatingWebhookConfigurations and MutatingWebhookConfigurations registered by the operator. Webhooks have cluster-wide impact — a compromised webhook can intercept all API calls.

### 5. Operand Namespaces

Queries each owned CRD for instances across the cluster. The namespaces containing these CRs are where the operator's operands live.

### 6. RBAC Drift (OpenShift/OLM)

Compares permissions declared in the CSV (`spec.install.spec.clusterPermissions`) against actual ClusterRole rules in the cluster. Drift indicates permission creep across operator upgrades.

### 7. Supply Chain

- **Image source** — registry and digest
- **Catalog source** — which OLM catalog the operator came from
- **Update channel** — stable, fast, or development
- **InstallPlan approval** — Automatic (risky) vs Manual

### 8. Availability & Resilience

- **Replicas** — single replica = single point of failure
- **PodDisruptionBudget** — operator eviction during maintenance
- **Resource limits** — resource starvation DoS risk
- **Liveness/readiness probes** — failure detection

### 9. Blast Radius

Computed from RBAC scope, CRD scope, webhook presence, and operand namespace count:
- **CRITICAL** — cluster-admin equivalent or wildcard access + webhooks
- **HIGH** — cluster-wide read + manages operands in multiple namespaces
- **MEDIUM** — access limited to a few namespaces
- **LOW** — single namespace, limited permissions

## Example Output

```
======================================================================
OPERATOR ACCESS MAP
======================================================================

Operator:        cluster-monitoring-operator
Deployment:      cluster-monitoring-operator
Namespace:       openshift-monitoring
ServiceAccount:  cluster-monitoring-operator
Image:           quay.io/openshift-release-dev/ocp-v4.0-art-dev@sha256:...
Blast Radius:    CRITICAL

----------------------------------------------------------------------
Namespace Access Map
----------------------------------------------------------------------
  [cluster-wide]                           -- ClusterRole with 105 rules
  openshift-monitoring                     -- operator home, full access
  openshift-user-workload-monitoring       -- manages operands

----------------------------------------------------------------------
Webhooks (3)
----------------------------------------------------------------------
  [Validating] prometheusrules.openshift.io
  [Validating] alertmanagerconfigs.openshift.io
  [Validating] monitoringconfigmaps.openshift.io

----------------------------------------------------------------------
Dangerous Permissions (26)
----------------------------------------------------------------------
  [CRITICAL] alertmanagers (*) - cluster-wide - Wildcard access
  [HIGH] clusterrolebindings (create, update, delete) - RBAC manipulation
  [HIGH] secrets (list, watch) - Cluster-wide secret read access

----------------------------------------------------------------------
Availability & Resilience
----------------------------------------------------------------------
  Replicas:        1 [SINGLE POINT OF FAILURE]
  PDB:             No [EVICTION RISK]
  Resource Limits: No [DoS RISK]
  Liveness Probe:  No
  Readiness Probe: No
```

## Operator Exploitation Analysis

Beyond configuration scanning, the tool analyzes operators for active exploitation vectors.

### CRD Schema Analysis

Inspects each owned CRD's OpenAPI schema for fields that could be abused to escalate privileges through the operator's reconciliation loop:

| Exploitable Field | Risk | Example |
|-------------------|------|---------|
| `securityContext.privileged` | Pod runs privileged via CR | Create CR with `privileged: true` |
| `image` / `containers[].image` | Arbitrary image injection | CR specifies attacker-controlled image |
| `command` / `args` | Arbitrary command execution | CR injects commands into reconciled pod |
| `hostPath` / `volumes` | Host filesystem access | CR mounts sensitive host paths |
| `serviceAccountName` | SA swapping | CR specifies high-privilege SA |

**SARIF Rules:** K8S-SEC-040 through K8S-SEC-044

### Exposed SA-to-Operator Chain Tracing

Maps the chain from a low-privilege workload SA to operator-level access:

1. Discovers which non-operator SAs can create CRs for operator-owned CRDs
2. Traces whether created CRs result in workloads with the operator's SA or elevated permissions
3. Identifies indirect escalation: workload SA -> CR creation -> operator reconciles -> privileged pod

**SARIF Rules:** K8S-SEC-045 through K8S-SEC-048

### Exploitation Demonstration (`prove_exploit`)

The `prove_exploit` MCP tool (or `--prove-exploit` CLI flag) safely demonstrates an exploitation chain:

1. Creates a minimal test CR with the exploitable field set
2. Observes operator reconciliation (does the operator create the expected privileged resource?)
3. Captures evidence: the created resource's spec showing the exploited configuration
4. Cleans up the test CR and any reconciled resources
5. Reports the full chain with evidence

Safety controls: dry-run preview by default, test CRs use `recon-test-` prefix, cleanup in `finally` block, agent confirms before
executing.

## SARIF Rules

| Rule | Finding | Severity |
|------|---------|----------|
| K8S-SEC-015 | Overpermissioned operator SA (secrets, wildcards) | CRITICAL |
| K8S-SEC-016 | Operator can manipulate RBAC (create ClusterRoleBindings) | HIGH |
| K8S-SEC-017 | Operator owns cluster-scoped CRDs | MEDIUM |
| K8S-SEC-018 | RBAC drift (actual exceeds CSV declared) | HIGH |
| K8S-SEC-019 | Automatic InstallPlan approval | MEDIUM |
| K8S-SEC-040 | CRD field allows privileged container creation | CRITICAL |
| K8S-SEC-041 | CRD field allows arbitrary image injection | HIGH |
| K8S-SEC-042 | CRD field allows arbitrary command execution | HIGH |
| K8S-SEC-043 | CRD field allows host filesystem mount | CRITICAL |
| K8S-SEC-044 | CRD field allows SA swapping | HIGH |
| K8S-SEC-045 | Non-operator SA can create exploitable CRs | HIGH |
| K8S-SEC-046 | Operator config writable by non-operator SA | HIGH |
| K8S-SEC-047 | Exposed operator SA with broad permissions | CRITICAL |
| K8S-SEC-048 | Non-operator SA can exec into operator pod | CRITICAL |

## Operator Profile

When scanning an operator, the tool infers what it does and maps to business impact:

- **Purpose inference** from CSV metadata, CRD field descriptions, container image name, environment variables, and deployment labels
- **10 categories**: database, messaging, certificate, monitoring, logging, storage, networking, security, CI/CD, virtualization
- **Data sensitivity** and **business impact** auto-generated from the inferred category
- **Data flow mapping**: traces secret mounts, ConfigMap mounts, and env secretKeyRefs across operator and operand pods

## Persistence Testing

`--test-persistence` checks whether a compromised operator SA can maintain access:

| Mechanism | What's Tested | Severity |
|-----------|--------------|----------|
| RBAC Persistence | Can SA create ClusterRoleBindings? | CRITICAL |
| Webhook Injection | Can SA create webhook configurations? | CRITICAL |
| Subscription Tampering | Can SA modify OLM Subscriptions? | HIGH |
| HostPath Persistence | Writable hostPath to /, /etc, /root, /var? | CRITICAL |

All checks use `auth can-i` (read-only) by default. Use `--no-dry-run` for live testing.

## OpenShift vs Kubernetes

| Capability | OpenShift | Vanilla Kubernetes |
|-----------|-----------|-------------------|
| Operator discovery | Deployment + OLM CSV | Deployment only |
| RBAC drift detection | CSV vs ClusterRole comparison | Not available (no CSV) |
| Supply chain data | Subscription channel, catalog, approval | Not available |
| CRD discovery | CSV `owned` field + label heuristics | Label heuristics only |
| SCC analysis | SCC annotations on pods | Skipped |

The tool auto-detects the platform and uses the richest data source available.
