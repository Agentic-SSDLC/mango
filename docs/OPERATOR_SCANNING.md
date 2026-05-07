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

## SARIF Rules

| Rule | Finding | Severity |
|------|---------|----------|
| K8S-SEC-015 | Overpermissioned operator SA (secrets, wildcards) | CRITICAL |
| K8S-SEC-016 | Operator can manipulate RBAC (create ClusterRoleBindings) | HIGH |
| K8S-SEC-017 | Operator owns cluster-scoped CRDs | MEDIUM |
| K8S-SEC-018 | RBAC drift (actual exceeds CSV declared) | HIGH |
| K8S-SEC-019 | Automatic InstallPlan approval | MEDIUM |

## OpenShift vs Kubernetes

| Capability | OpenShift | Vanilla Kubernetes |
|-----------|-----------|-------------------|
| Operator discovery | Deployment + OLM CSV | Deployment only |
| RBAC drift detection | CSV vs ClusterRole comparison | Not available (no CSV) |
| Supply chain data | Subscription channel, catalog, approval | Not available |
| CRD discovery | CSV `owned` field + label heuristics | Label heuristics only |
| SCC analysis | SCC annotations on pods | Skipped |

The tool auto-detects the platform and uses the richest data source available.
