# kubectl-recon Roadmap

## Vision

kubectl-recon serves two audiences with one tool:

1. **Penetration testers** — aids manual pentesting by automating reconnaissance, mapping attack surfaces, and generating actionable findings with compliance context. A pentester points it at an operator and gets a prioritized list of what to investigate first, with attack scenarios and commands ready to run.

2. **Agentic workflows** — runs autonomously in CI/CD pipelines and AI-driven security assessments. Structured output (JSON, SARIF, MCP tools) enables AI agents to consume findings, chain attack paths, and prioritize what requires human attention. The tool handles the breadth; the human focuses on depth.

Every feature across all phases is designed to work in both modes. CLI flags and markdown reports serve the human pentester. JSON output, MCP tools, and exit codes serve the agent. The goal is to automate identification of low-hanging fruit and surface the highest-value targets for manual testing — so pentesters spend their limited engagement time on exploitation and validation, not enumeration.

## Current State (v1.1.0)

kubectl-recon is a Kubernetes/OpenShift security scanner with offline checks (40+ pod security rules, log secret scanning, event monitoring), AI-powered analysis via Gemini, SARIF/JSON/Markdown output, CI/CD pipeline gating (`--fail-on`), compliance framework mapping (CIS, NIST, NSA/CISA), and an MCP server for Claude integration.

---

## Phase 1: Operator-Aware Scanning (Next)

### Scan by Operator Name

Currently the tool targets namespaces (`-n production`). But operators span multiple namespaces — the operator pod runs in one namespace while it manages resources, watches CRDs, and holds RBAC across many others. Scanning a single namespace misses the full blast radius.

```bash
# Scan by operator name — automatically discovers all relevant namespaces
kubectl recon --operator cluster-monitoring-operator
kubectl recon --operator elasticsearch-operator --comprehensive --offline-only -o report.md

# List what an operator can reach
kubectl recon --operator cluster-monitoring-operator --map-access
```

**Operator discovery:**
1. Find the operator's Deployment/Pod by name, label (`app.kubernetes.io/name`), or CSV (ClusterServiceVersion) in OLM-managed clusters
2. Identify the operator's ServiceAccount(s)
3. Map the full scope from there

**Namespace & access mapping (`--map-access`):**

Enumerate everywhere the operator has reach and how:

| Access Vector | How to Discover | Example |
|--------------|----------------|---------|
| **Operator namespace** | Where the operator pod runs | `openshift-monitoring` |
| **Operand namespaces** | Namespaces containing CRs the operator manages | `openshift-user-workload-monitoring` |
| **RBAC grants** | ClusterRoleBindings and RoleBindings referencing the operator's SA | Read secrets in `kube-system`, patch deployments in `openshift-*` |
| **CRD scope** | CRDs the operator owns (from CSV or CRD `.spec.group`) — cluster-scoped CRDs mean cluster-wide impact | `prometheuses.monitoring.coreos.com` |
| **Watched namespaces** | Operator's `WATCH_NAMESPACE` env var, or CSV `spec.installModes` (OwnNamespace, SingleNamespace, MultiNamespace, AllNamespaces) | Watches all namespaces |
| **Webhook reach** | ValidatingWebhookConfigurations / MutatingWebhookConfigurations the operator registers — these intercept API calls cluster-wide | Validates all Pod creates |
| **Secret access** | Secrets the operator's SA can read across namespaces (potential credential exposure) | TLS certs in 5 namespaces |
| **Network reach** | Services/endpoints the operator connects to (discovered from env vars, ConfigMaps, CRD specs) | Prometheus scrapes 12 namespaces |

**Output: operator access report**
```
Operator: cluster-monitoring-operator
Namespace: openshift-monitoring
ServiceAccount: cluster-monitoring-operator

Namespace Access Map:
  openshift-monitoring          — operator home, full access
  openshift-user-workload-monitoring — manages Prometheus/Alertmanager operands
  kube-system                   — reads endpoints, configmaps
  openshift-config              — reads configmaps (cluster config)
  openshift-config-managed      — reads configmaps
  [cluster-wide]                — ClusterRole: monitoring-edit (get/list/watch on pods, services, endpoints in ALL namespaces)

CRDs Owned (cluster-scoped):
  - prometheuses.monitoring.coreos.com
  - alertmanagers.monitoring.coreos.com
  - servicemonitors.monitoring.coreos.com
  - prometheusrules.monitoring.coreos.com

Webhooks: none

Blast Radius: HIGH — cluster-wide read access + manages operands in 2 namespaces
```

**When `--operator` is used with scan flags:**
- `--scan-pods` scans pods in ALL discovered namespaces (operator + operand namespaces)
- `--scan-logs` scans logs across all relevant namespaces
- Recon mode maps the operator's full attack surface across namespace boundaries
- Findings are grouped by namespace in the report

**RBAC drift detection:**
Compare the operator's declared permissions (from CSV `spec.install.spec.clusterPermissions`) against actual RBAC in the cluster. Operators accumulate permissions over upgrades that may not be cleaned up:
```
RBAC Drift:
  DECLARED (CSV): get/list/watch pods, services, endpoints
  ACTUAL (ClusterRole): get/list/watch/create/delete pods, services, endpoints, secrets
  DRIFT: +create/delete on pods, services, endpoints; +full access to secrets (UNDECLARED)
```

**Operator supply chain assessment:**
- Image source: is the operator from a certified/Red Hat catalog, community, or custom?
- Image signature verification: is the operator image signed and verified?
- Subscription channel: is it tracking `stable`, `fast`, or a development channel?
- InstallPlan approval: `Automatic` (risky — untrusted code auto-deploys) vs `Manual`
- Operator dependency chain: what other operators does it depend on? Compromising a dependency (e.g., cert-manager) compromises all dependents

**Privilege escalation via CR creation:**
If a user with limited RBAC can create Custom Resources that the operator reconciles, the operator acts on their behalf with the operator's own elevated privileges. Map which CRs trigger what actions:
```
Escalation Paths:
  User creates ServiceMonitor CR → Operator creates RBAC (ClusterRole, ClusterRoleBinding) with its SA
  User creates PrometheusRule CR → Operator writes to Prometheus config (potential injection)
  User creates Alertmanager CR → Operator creates StatefulSet with secrets access
```

**Operand security posture:**
The resources an operator creates (its operands) often have different — sometimes weaker — security posture than the operator itself. Scan operand pods and compare:
- Does the operator create pods with more privileges than itself?
- Are operand service accounts overpermissioned relative to their function?
- Do operand pods mount secrets they don't need?

**OpenShift OLM integration:**
On OLM-managed clusters, the operator's ClusterServiceVersion (CSV) provides rich metadata:
- `spec.installModes` — which namespace scopes are supported
- `spec.install.spec.permissions` / `clusterPermissions` — declared RBAC
- `spec.customresourcedefinitions.owned` — CRDs the operator manages
- `spec.webhookdefinitions` — webhooks the operator registers

```bash
# Use OLM CSV as the source of truth
kubectl recon --operator cluster-monitoring-operator --use-csv
```

---

## Phase 2: Finding Management

### Mute / Ignore / Acknowledge Findings

Allow teams to suppress known-accepted findings so scans only surface new issues.

**`.recon-ignore` policy file:**
```yaml
rules:
  - rule: K8S-SEC-001
    namespace: openshift-monitoring
    pod: node-exporter-*
    reason: "Required for host metrics collection"
    tracker: JIRA-1234
    expires: 2026-12-31

  - rule: K8S-SEC-011
    namespace: kube-system
    reason: "NetworkPolicies managed by Calico operator"
    tracker: JIRA-5678
```

**Behavior:**
- Suppressed findings still appear in output but marked as `acknowledged`
- `--fail-on` skips acknowledged findings
- JSON/SARIF output includes acknowledgment metadata (tracker URL, reason, expiry)
- Expired acknowledgments automatically resurface
- `--show-acknowledged` flag to include them in reports
- `--strict` flag to ignore the policy file entirely

**Why this matters:** Without this, teams get alert fatigue from repeated known findings (e.g., node-exporter is always privileged by design). The `tracker` field creates the link between scan findings and risk acceptance documentation that auditors need.

---

## Phase 3: Issue Tracker Integration

### JIRA Integration

The primary use case is saving complete scan results to a JIRA issue as an audit artifact, with a human-readable summary for reviewers.

**Core capability: scan results → JIRA issue**

```bash
# Create a new issue with full scan results attached
kubectl recon -n production --comprehensive --offline-only --jira-project SECOPS

# Attach results to an existing issue
kubectl recon -n production --comprehensive --offline-only --jira-issue SECOPS-1234

# Scan and upload with a specific severity threshold for the summary
kubectl recon -n production --comprehensive --offline-only --jira-project SECOPS --jira-summary-threshold HIGH
```

**What gets created/attached:**
- **Issue summary**: one-line title (e.g., "kubectl-recon: openshift-monitoring — 14 CRITICAL, 2 HIGH, 104 MEDIUM findings")
- **Description body**: executive summary with severity counts, scan metadata (cluster version, node count, timestamp, scope), top CRITICAL/HIGH findings with remediation guidance, and a link to the full report attachment
- **Attachments**: full markdown report, JSON results, and optionally SARIF — the same files that `--format all -o basename` produces
- **Labels**: auto-tagged with namespace, cluster, severity level, scan date
- **Components/custom fields**: configurable mapping for org-specific JIRA workflows

**Additional capabilities:**
- Update an existing issue with new scan results (append as comment + replace attachments)
- Link findings to existing tickets via `.recon-ignore` tracker field
- JIRA ticket reference shown in scan output when `--jira-issue` is used
- CI/CD mode: create/update issue silently, return issue key for downstream pipeline steps

**Configuration (`.kubectl-recon.yaml`):**
```yaml
jira:
  url: https://jira.company.com
  project: SECOPS
  issue_type: Task
  labels: ["kubectl-recon", "security-scan"]
  assignee: security-team
  # Optional: map to custom fields
  custom_fields:
    environment: "production"
    risk_level_field: "customfield_10042"
```

**Authentication:**
```bash
export JIRA_TOKEN="your-api-token"
# or
export JIRA_PAT="your-personal-access-token"
```

**Depends on:** Phase 2 (finding management / `.recon-ignore`)

---

## Phase 4: Baseline Comparison & Trending

### Delta Reporting

Compare current scan against a previous baseline to show only what changed.

```bash
# Save baseline
kubectl recon -n production --comprehensive --offline-only --format json -o baseline.json

# Compare against baseline (later)
kubectl recon -n production --comprehensive --offline-only --baseline baseline.json -o delta-report.md
```

**Output:**
- New findings (not in baseline)
- Fixed findings (in baseline but not current)
- Unchanged findings (still present)
- Regression detection for CI/CD (fail if new CRITICAL findings introduced)

**Use cases:**
- Pre/post deployment comparison
- Sprint-over-sprint security posture tracking
- Compliance trend dashboards
- PR-level regression gates ("this PR introduces 2 new HIGH findings")

---

## Phase 5: Custom Rules & Policy Engine

### User-Defined Security Rules

Allow organizations to define custom checks beyond the built-in 14 rules.

**`.recon-policy.yaml`:**
```yaml
rules:
  - id: CUSTOM-001
    description: "Images must come from internal registry"
    check: image_registry
    allowed: ["registry.internal.company.com", "quay.io/myorg"]
    severity: CRITICAL
    compliance:
      internal: ["IMG-POLICY-001"]

  - id: CUSTOM-002
    description: "No pods in default namespace"
    check: namespace
    denied: ["default"]
    severity: HIGH

  - id: CUSTOM-003
    description: "All containers must have memory limits above 64Mi"
    check: resource_limits
    memory_min: "64Mi"
    severity: MEDIUM
```

**Stretch:** OPA/Rego integration for complex policy logic.

**When to build:** Only when organizations need checks that don't fit the built-in rules. The built-in checks cover the 80% case.

---

## Phase 6: In-Cluster Active Reconnaissance

### Ephemeral Recon Pod

Deploy a short-lived container into the target namespace to perform active checks from inside the cluster network — the attacker's perspective that external scanning can never replicate.

```bash
kubectl recon -n production --active-recon
kubectl recon -n production --active-recon --recon-image registry.company.com/recon-tools:latest
```

**How it works:**
1. Deploys an ephemeral pod (using `kubectl run --rm -i --restart=Never`) with a minimal recon image
2. Runs active checks from inside the namespace's network context
3. Streams results back to the scanner
4. Pod auto-deletes on completion (or on timeout)
5. Uses the namespace's default ServiceAccount (or `--recon-sa` to specify one) to test actual permissions

**Active checks performed from inside the cluster:**

*Network & Service Discovery:*
- **Internal port scanning** — discover services reachable from the namespace (TCP connect scan, not SYN)
- **Cross-namespace service access** — attempt connections to services in other namespaces to verify network segmentation
- **DNS enumeration** — resolve internal service names, wildcard DNS, discover cross-namespace service visibility
- **Network policy enforcement verification** — attempt connections to services that should be blocked by NetworkPolicies, confirming policies are enforced (not just declared)
- **Egress testing** — test outbound internet access and which external endpoints are reachable (can the operator phone home to arbitrary hosts?)

*Cryptography & TLS:*
- **Internal TLS validation** — check certificate chains, expiry, cipher suites, and protocol versions on service-to-service communication
- **mTLS enforcement** — verify mutual TLS is required (not just offered) between services, especially for service mesh configurations
- **Certificate authority trust** — identify what CAs are trusted inside the pod and whether custom/internal CAs are properly configured
- **Plaintext service detection** — flag internal services accepting unencrypted connections (HTTP, unencrypted Redis/Postgres/AMQP)

*Cloud & Infrastructure:*
- **Cloud metadata service probing** — test access to provider metadata endpoints (AWS 169.254.169.254 + IMDSv2, Azure IMDS 169.254.169.254, GCP metadata.google.internal)
- **Credential harvesting from metadata** — if metadata is accessible, check for IAM role credentials, instance identity tokens, project metadata
- **Kubernetes API access from pod** — test what the in-pod service account token can reach on the API server (compare actual vs declared RBAC)
- **kubelet API probing** — attempt to reach the kubelet read-only port (10255) and read-write port (10250) from within the pod
- **etcd probing** — test if etcd endpoints (2379/2380) are reachable from the namespace

*Operator-Specific Lateral Movement:*
- **Operator CRD enumeration** — list Custom Resource Definitions the operator manages and test if the recon pod can read/modify them
- **Operator webhook endpoints** — identify and probe admission/conversion webhooks the operator exposes (misconfigured webhooks = cluster-wide impact)
- **Conversion webhook exploitation** — CRD version conversion webhooks handle all resource migration; a compromised webhook can modify any resource being converted
- **Shared secret access** — test if secrets from other namespaces are accessible (e.g., via overpermissioned ClusterRoles the operator uses)
- **Operator service account impersonation** — if the operator's SA has impersonation rights, test what identities it can assume
- **Cross-namespace resource access** — test if the operator's RBAC grants read/write to resources in namespaces it shouldn't touch
- **Leader election hijacking** — the operator's leader election lease (ConfigMap or Lease object) may be writable; hijacking it can disrupt HA or inject a rogue leader
- **Finalizer abuse** — test if the recon pod can add/modify finalizers on resources the operator manages; finalizers can block deletion (DoS) or trigger unexpected reconciliation loops
- **Operator config injection** — test if ConfigMaps/Secrets the operator reads for configuration are writable; modifying them can change operator behavior (e.g., change a registry URL, disable TLS verification, alter reconciliation parameters)
- **Reconciliation trigger testing** — create/modify a CR and observe what resources the operator creates in response; map the blast radius of a single CR change (does one ServiceMonitor CR cause the operator to create ClusterRoles?)

*Runtime Environment:*
- **Mounted filesystem inspection** — enumerate what's actually mounted in the pod (hostPath leaks, projected volumes, configmaps with sensitive data)
- **Environment variable enumeration** — check for credentials, API keys, connection strings injected via env vars
- **Process namespace visibility** — if hostPID is shared, enumerate visible host processes
- **Container runtime socket access** — test if Docker/CRI-O/containerd sockets are reachable
- **Kernel capability testing** — probe which Linux capabilities the container actually has at runtime (vs what the spec declares)
- **Writable path discovery** — find writable directories that could be used for persistence or payload staging

*Service Mesh & Proxy:*
- **Sidecar detection** — identify injected sidecars (Envoy, Istio, Linkerd) and their configuration
- **Sidecar bypass testing** — test if traffic can bypass the service mesh proxy (direct pod IP vs service name)
- **Proxy admin endpoint access** — check if sidecar admin endpoints (Envoy :15000, Istio :15020) are accessible and what they expose

**Recon pod spec:**
- Image: configurable, defaults to a minimal image with `curl`, `nmap`, `openssl`, `nslookup`
- Resources: strict limits (100m CPU, 128Mi memory)
- Security: `runAsNonRoot`, drop ALL capabilities, read-only root filesystem
- Timeout: configurable, defaults to 120 seconds
- Cleanup: `--restart=Never` + `activeDeadlineSeconds` ensures cleanup even on crash

**Safety controls:**
- `--dry-run` flag to show the pod spec without deploying
- No exploitation — only TCP connect, DNS, TLS, and HTTP probes
- Audit log entry: the pod creation is logged in cluster audit logs
- Requires explicit `--active-recon` flag (never runs by default)
- Optional `--recon-namespace` to deploy in a separate namespace from the target
- `--active-recon-scope` to limit which check categories run (e.g., `--active-recon-scope network,tls` to skip cloud metadata probing)

**New SARIF rules:**
- K8S-SEC-020: `MetadataServiceAccessible` — cloud metadata endpoint reachable from pod
- K8S-SEC-021: `WeakInternalTLS` — expired certs, weak ciphers, no mTLS on internal services
- K8S-SEC-022: `NetworkPolicyBypass` — connections succeed that NetworkPolicies should block
- K8S-SEC-023: `ExcessiveServiceAccountPermissions` — SA token has more access than expected
- K8S-SEC-024: `CrossNamespaceAccess` — pod can reach services or resources in other namespaces it shouldn't
- K8S-SEC-025: `PlaintextInternalService` — internal service accepts unencrypted connections
- K8S-SEC-026: `KubeletAPIAccessible` — kubelet API reachable from pod
- K8S-SEC-027: `UnrestrictedEgress` — pod has unrestricted outbound internet access
- K8S-SEC-028: `SidecarBypass` — traffic can bypass service mesh proxy
- K8S-SEC-029: `OperatorCRDExposure` — operator CRDs readable/writable from unauthorized context

**Depends on:** Phase 2 (finding management), Phase 4 (baseline comparison for before/after NetworkPolicy deployment)

---

## Phase 7: Agentic Penetration Testing

### Verification Agent

After identifying potential issues, have the agent attempt safe verification:

- `kubectl auth can-i` checks to verify RBAC findings
- DNS resolution of ingress hosts to confirm exposure
- Service port probing (TCP connect only, no exploitation)
- Token permission enumeration for discovered service accounts
- Each verification tagged as CONFIRMED vs POTENTIAL

### Attack Path Chaining

Chain findings into operator-aware attack graphs:
- "SA X has secret-read → Pod Y mounts host docker socket → container escape path to cluster admin"
- "User creates CR → operator creates ClusterRoleBinding → privilege escalation to cluster-admin"
- "Operator config ConfigMap writable → change image registry URL → supply chain injection on next reconciliation"
- Prioritize by exploitability, not just individual severity
- Output attack paths as structured data for agentic consumption

### Iterative Agent Loop

Agent runs initial scan → identifies gaps → decides what additional data to gather → re-analyzes:
- Finds overpermissioned SA → checks what pods use it → checks network egress → assesses exfiltration risk
- Maps operator reconciliation: creates test CR → observes what operator does → identifies escalation paths
- Compares operator audit logs against declared RBAC → finds unused permissions or unexpected access patterns
- Uses Claude tool-use / ReAct pattern for multi-step reasoning

### Operator Availability & Resilience Assessment

Assess what happens when the operator is disrupted:
- Is the operator a single point of failure (single replica, no PDB)?
- What happens to operands when the operator pod is killed? Do they keep running or degrade?
- Can resource starvation of the operator pod (no resource limits) be used as a DoS vector?
- Does the operator handle its own restart gracefully (idempotent reconciliation)?

**Depends on:** MCP server (already built), Phase 2 (finding management), Phase 6 (active recon)

---

## Contributing

If you're interested in working on any of these features, open an issue to discuss the approach before submitting a PR. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.
