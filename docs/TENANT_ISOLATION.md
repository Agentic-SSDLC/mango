# Multi-Tenancy Isolation Testing

Shared Kubernetes clusters are only as secure as their namespace isolation. kubectl-recon systematically tests whether tenants can access each other's resources, network, and nodes — and proves it with a simulated attacker tenant.

## Why This Matters

Generic scanners check if NetworkPolicies exist. kubectl-recon asks the real question: **"If I'm tenant A, what can I actually see and reach in tenant B?"** It answers this from both RBAC and network perspectives, with both passive analysis and active proof.

## Two Modes

### Passive Checks (`--tenant-isolation`)

Six checks that analyze existing configuration without creating any resources:

| Check | What It Tests | Rules |
|-------|--------------|-------|
| **SA Isolation Matrix** | Can SAs in namespace A read secrets, list pods, exec, or create deployments in namespace B? Tests 6 verb/resource combinations per SA per target. | K8S-SEC-084 |
| **Webhook Tenant Scope** | Do MutatingWebhooks or ValidatingWebhooks installed by one tenant apply cluster-wide? | K8S-SEC-087 |
| **Resource Quotas** | Does each tenant namespace have ResourceQuota and LimitRange to prevent resource exhaustion? | K8S-SEC-088, K8S-SEC-089 |
| **Node Scheduling** | Are tenants constrained to specific node pools via nodeSelector/nodeAffinity, or can they co-schedule freely? | K8S-SEC-090 |
| **Data-Plane Network** | Does each tenant have a default-deny NetworkPolicy? Do any policies explicitly allow cross-tenant traffic? | K8S-SEC-093, K8S-SEC-094 |
| **Cross-Namespace References** | Do Ingress resources use dangerous annotations (configuration-snippet, server-snippet)? Do ExternalName services point to other tenants? | K8S-SEC-091, K8S-SEC-092 |

### Active Check (`--tenant-test`)

Deploys a real pod in a separate namespace and proves isolation from the inside:

1. **API access** — Can the pod's SA read secrets, list pods, or get configmaps in the target namespace?
2. **Network reach** — Can the pod curl services in the target namespace?
3. **DNS discovery** — Can the pod resolve service names in the target namespace?
4. **Cloud metadata** — Is the metadata service (169.254.169.254) accessible?
5. **Egress** — Can the pod reach the internet?

The pod is automatically cleaned up after testing.

## Usage

```bash
# Passive checks — discover all non-system namespaces, test isolation between them
oc recon -A --tenant-isolation --offline-only

# Passive checks — test specific tenant namespaces
oc recon -n target-ns --tenant-isolation --tenant-namespaces team-alpha,team-beta --offline-only

# Active test — create a temporary attacker namespace, test against target
oc recon --tenant-test -n target-ns --offline-only

# Active test — use an existing namespace as the attacker
oc recon --tenant-test --tenant-ns team-alpha -n team-beta --offline-only

# Dry-run — see what would happen without creating anything
oc recon --tenant-test -n target-ns --dry-run

# Combined with full assessment
oc recon --operator target-operator --full -o report
# --full automatically includes --tenant-isolation
```

### MCP (Claude Code)

```
# Passive isolation checks
scan_tenant_isolation(namespace="team-beta", tenant_namespaces="team-alpha,team-gamma")

# Auto-discover all tenants
scan_tenant_isolation(all_namespaces=True)

# Simulated attacker tenant
scan_tenant_test(target_namespace="team-beta", tenant_namespace="team-alpha")

# Dry-run preview
scan_tenant_test(target_namespace="team-beta", dry_run=True)
```

## SA Isolation Matrix Output

The signature output — shows exactly which SAs can cross namespace boundaries:

```
=== TENANT ISOLATION MATRIX ===

SA: team-alpha/deployer-sa
  -> team-beta:   secrets=YES  configmaps=YES  pods=YES  deployments=NO  serviceaccounts=NO  <- CRITICAL
  -> team-gamma:  secrets=NO   configmaps=NO   pods=NO   deployments=NO  serviceaccounts=NO

SA: team-gamma/ci-runner
  -> team-alpha:  secrets=NO   configmaps=YES  pods=YES  deployments=NO  serviceaccounts=NO
  -> team-beta:   secrets=NO   configmaps=NO   pods=NO   deployments=NO  serviceaccounts=NO

ISOLATION FAILURES: 1 cross-tenant access path found
```

## Tenant Namespace Discovery

How tenant namespaces are identified:

- **`-A`** — auto-discovers all non-system namespaces (excludes `kube-system`, `kube-public`, `kube-node-lease`, `default`, `openshift-*`)
- **`-n NS`** — uses that namespace as the target, discovers its non-system neighbors
- **`--tenant-namespaces NS1,NS2`** — explicit list
- The target namespace is **never filtered** — even `openshift-monitoring` is included if you target it explicitly
- Discovery caps at 20 namespaces with a warning; use explicit list for larger clusters

## Simulated Attacker Tenant Modes

| Mode | Command | Namespace Created? | Cleanup |
|------|---------|-------------------|---------|
| **Temporary namespace** | `--tenant-test -n target` | Yes — `recon-tenant-{random}` | Pod + namespace deleted |
| **Existing namespace** | `--tenant-test --tenant-ns attacker -n target` | No | Pod deleted, namespace untouched |
| **Dry-run** | `--tenant-test -n target --dry-run` | No | Nothing created |

If namespace creation fails (no permissions), the tool suggests using `--tenant-ns` with an existing namespace.

## SARIF Rules

| Rule | Name | Severity | Attacker Profile |
|------|------|----------|-----------------|
| K8S-SEC-084 | CrossTenantResourceAccess | Critical/Important | Malicious Tenant |
| K8S-SEC-085 | TenantNetworkReach | Important | Malicious Tenant |
| K8S-SEC-086 | TenantAPIAccess | Critical | Malicious Tenant |
| K8S-SEC-087 | WebhookCrossTenantScope | Critical/Important | Malicious Tenant |
| K8S-SEC-088 | MissingResourceQuota | Moderate | Malicious Tenant |
| K8S-SEC-089 | MissingLimitRange | Low | Malicious Tenant |
| K8S-SEC-090 | NoNodeSchedulingIsolation | Moderate | Malicious Tenant |
| K8S-SEC-091 | CrossNamespaceCRDReference | Important | Malicious Tenant |
| K8S-SEC-092 | IngressAnnotationInterference | Important | Malicious Tenant |
| K8S-SEC-093 | MissingDefaultDenyPerTenant | Important | Malicious Tenant, Compromised Pod |
| K8S-SEC-094 | CrossTenantNetworkAllowed | Moderate | Malicious Tenant, Compromised Pod |
