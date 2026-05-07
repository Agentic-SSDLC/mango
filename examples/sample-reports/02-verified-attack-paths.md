======================================================================
OPERATOR ACCESS MAP
======================================================================

Operator:        vuln-operator
Deployment:      vuln-operator
Namespace:       vuln-operator
ServiceAccount:  vuln-operator-sa
Image:           alpine:latest
Blast Radius:    CRITICAL

----------------------------------------------------------------------
Namespace Access Map
----------------------------------------------------------------------
  [cluster-wide]                           -- 
  vuln-operator                            -- operator home namespace
  vuln-workloads                           -- via RoleBinding vuln-operator-workloads

----------------------------------------------------------------------
CRDs Owned (1 total, 0 cluster-scoped)
----------------------------------------------------------------------
  - vulnapps.vuln.example.com (VulnApp)

----------------------------------------------------------------------
Webhooks (0)
----------------------------------------------------------------------
  None registered

----------------------------------------------------------------------
Dangerous Permissions (4)
----------------------------------------------------------------------
  [CRITICAL] * (*) - cluster-wide - Wildcard access
  [HIGH] clusterroles (create, bind, escalate, get, list, watch, update, delete) - cluster-wide - RBAC manipulation
  [HIGH] clusterrolebindings (create, bind, escalate, get, list, watch, update, delete) - cluster-wide - RBAC manipulation

----------------------------------------------------------------------
Supply Chain
----------------------------------------------------------------------
  Image:           alpine:latest

----------------------------------------------------------------------
Availability & Resilience
----------------------------------------------------------------------
  Replicas:        1 [SINGLE POINT OF FAILURE]
  PDB:             No [EVICTION RISK]
  Resource Limits: No [DoS RISK]
  Liveness Probe:  No
  Readiness Probe: No

----------------------------------------------------------------------
Scan Scope (2 namespaces)
----------------------------------------------------------------------
  - vuln-operator
  - vuln-workloads

======================================================================

## Scan Metadata

| Field | Value |
|-------|-------|
| Scanner | kubectl-recon v1.1.0 |
| Scan Start | 2026-05-07T09:34:57Z |
| Scan End | 2026-05-07T09:35:12Z |
| Cluster Version | 1.34 |
| Nodes | 2 |
| Scope | operator: vuln-operator |
| Arguments | `--operator vuln-operator --offline-only --verify --attack-paths --format all -o examples/sample-reports/02-verified-attack-paths` |

# Security Scan Results


### CRITICAL (9 issues)

🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Uses HOST NETWORK - Pod can access host's network stack and sniff traffic
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Uses HOST PID namespace - Can see and kill processes on the host
🚨 vuln-operator/vuln-operator-8484cbd976-p2552[operator]: PRIVILEGED container - Has full access to host devices and can break container isolation
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Mounts SENSITIVE host path '/' - Can access/modify critical host files
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Mounts SENSITIVE host path '/etc' - Can access/modify critical host files
🚨 vuln-operator/vuln-operator-8484cbd976-p2552: Using SCC 'node-exporter' - Grants full host access and elevated privileges
🚨 vuln-operator/vuln-operator-sa: SA bound to cluster-admin via ClusterRoleBinding 'vuln-operator-admin' - Full cluster access
🚨 vuln-operator/vuln-operator: Operator SA has Wildcard access on * (*) cluster-wide
🚨 vuln-operator/vuln-operator: Operator SA has Wildcard access on * (*) cluster-wide

### HIGH (12 issues)

⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Running as ROOT (UID 0) - Compromise could lead to container escape
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Privilege escalation ALLOWED - Process can gain more privileges than parent
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Using ':latest' or untagged image 'alpine:latest' - Unpredictable and irreproducible deployments
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Potentially sensitive env var 'DB_PASSWORD' set as plain value - Use secrets instead
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Potentially sensitive env var 'API_TOKEN' set as plain value - Use secrets instead
⚠️  vuln-operator/vuln-operator-sa: Wildcard RBAC role 'vuln-operator-role' grants * resources and * verbs via ClusterRoleBinding
⚠️  vuln-workloads/vuln-app[app]: Using ':latest' or untagged image 'registry.access.redhat.com/ubi9/ubi-minimal:latest' - Unpredictable and irreproducible deployments
⚠️  vuln-workloads/vuln-app[app]: Potentially sensitive env var 'SECRET_KEY' set as plain value - Use secrets instead
⚠️  vuln-workloads/vuln-app[app]: Potentially sensitive env var 'DATABASE_PASSWORD' set as plain value - Use secrets instead
⚠️  vuln-workloads/vuln-app: Using SCC 'anyuid' - Relaxed security constraints
⚠️  vuln-operator/vuln-operator: Operator SA can modify ClusterRoleBindings - RBAC manipulation risk
⚠️  vuln-operator/vuln-operator: Operator SA can modify ClusterRoleBindings - RBAC manipulation risk

### MEDIUM (14 issues)

⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Capabilities not dropped - Consider dropping ALL and adding only required ones
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Image 'alpine:latest' not pinned by digest - Tags can be overwritten
⚠️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No resource LIMITS set - Can consume unlimited CPU/memory (DoS risk)
⚠️  vuln-operator: No NetworkPolicies found - All pod-to-pod traffic is unrestricted
⚠️  vuln-operator/vuln-operator-sa: SA has RBAC escalation verbs (bind, escalate) via role 'vuln-operator-role'
⚠️  vuln-workloads/vuln-app[app]: No runAsUser specified - May default to root
⚠️  vuln-workloads/vuln-app[app]: allowPrivilegeEscalation not set - Defaults to true if running as root
⚠️  vuln-workloads/vuln-app[app]: Capabilities not dropped - Consider dropping ALL and adding only required ones
⚠️  vuln-workloads/vuln-app[app]: Image 'registry.access.redhat.com/ubi9/ubi-minimal:latest' not pinned by digest - Tags can be overwritten
⚠️  vuln-workloads/vuln-app[app]: No resource LIMITS set - Can consume unlimited CPU/memory (DoS risk)
⚠️  vuln-workloads/vuln-app: Using 'default' service account - Consider dedicated service account with minimal RBAC
⚠️  vuln-workloads: No NetworkPolicies found - All pod-to-pod traffic is unrestricted
⚠️  vuln-operator/vuln-operator: Operator has 1 replica - Single point of failure (DoS risk)
⚠️  vuln-operator/vuln-operator: Operator pod has no resource limits - Resource starvation DoS risk

### LOW (17 issues)

ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: Root filesystem is WRITABLE - Increases attack surface
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: imagePullPolicy 'IfNotPresent' on mutable tag - May run stale image
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No resource REQUESTS set - Scheduler cannot make optimal placement decisions
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No liveness probe - Kubernetes cannot detect and restart unhealthy containers
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552[operator]: No readiness probe - May receive traffic before ready
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552: Service account token auto-mounted - Disable if pod doesn't need K8s API access
ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552: No AppArmor profile specified - Consider adding for additional security
ℹ️  vuln-workloads/vuln-app[app]: Root filesystem is WRITABLE - Increases attack surface
ℹ️  vuln-workloads/vuln-app[app]: No resource REQUESTS set - Scheduler cannot make optimal placement decisions
ℹ️  vuln-workloads/vuln-app[app]: No liveness probe - Kubernetes cannot detect and restart unhealthy containers
ℹ️  vuln-workloads/vuln-app[app]: No readiness probe - May receive traffic before ready
ℹ️  vuln-workloads/vuln-app: Service account token auto-mounted - Disable if pod doesn't need K8s API access
ℹ️  vuln-workloads/vuln-app: No AppArmor profile specified - Consider adding for additional security
ℹ️  vuln-workloads/vuln-app: No seccomp profile specified - Consider using 'RuntimeDefault' or custom profile
ℹ️  vuln-operator/vuln-operator: No PodDisruptionBudget - Operator can be evicted during node maintenance
ℹ️  vuln-operator/vuln-operator: Operator has no liveness probe - Cluster cannot detect and restart unhealthy operator
ℹ️  vuln-operator/vuln-operator: Operator has no readiness probe - May receive traffic before ready

### INFO (1 issues)

ℹ️  vuln-operator/vuln-operator-8484cbd976-p2552: No SELinux context specified

---

--- OFFLINE LOG SECURITY SCAN ---
⚠️  WARNING: The following pods have logs matching sensitive regex patterns:
- Pod 'vuln-operator/vuln-operator-8484cbd976-p2552': Matches ['Generic Password/Token', 'AWS Access Key']
(Note: Raw log data was NOT sent to the AI. Only these metadata findings are included.)
--- OFFLINE LOG SECURITY SCAN ---
⚠️  WARNING: The following pods have logs matching sensitive regex patterns:
- Pod 'vuln-workloads/vuln-app': Matches ['Generic Password/Token', 'AWS Access Key']
(Note: Raw log data was NOT sent to the AI. Only these metadata findings are included.)
