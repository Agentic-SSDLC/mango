# kubectl-recon Roadmap

## Current State (v1.1.0)

kubectl-recon is a Kubernetes/OpenShift security scanner with offline checks (40+ pod security rules, log secret scanning, event monitoring), AI-powered analysis via Gemini, SARIF/JSON/Markdown output, CI/CD pipeline gating (`--fail-on`), compliance framework mapping (CIS, NIST, NSA/CISA), and an MCP server for Claude integration.

---

## Phase 1: Finding Management (Next)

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

## Phase 2: Issue Tracker Integration

### JIRA Integration

The primary use case is saving complete scan results to a JIRA issue as an audit artifact, with a human-readable summary for reviewers.

**Core capability: scan results → JIRA issue**

```bash
# Create a new issue with full scan results attached
kubectl recon -n production --all --offline-only --jira-project SECOPS

# Attach results to an existing issue
kubectl recon -n production --all --offline-only --jira-issue SECOPS-1234

# Scan and upload with a specific severity threshold for the summary
kubectl recon -n production --all --offline-only --jira-project SECOPS --jira-summary-threshold HIGH
```

**What gets created/attached:**
- **Issue summary**: one-line title (e.g., "kubectl-recon: openshift-monitoring — 14 CRITICAL, 2 HIGH, 104 MEDIUM findings")
- **Description body**: executive summary with severity counts, scan metadata (cluster version, node count, timestamp, scope), top CRITICAL/HIGH findings with remediation guidance, and a link to the full report attachment
- **Attachments**: full markdown report, JSON results, and optionally SARIF — the same files that `-o`, `--json-output`, and `--sarif-output` produce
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

**Depends on:** Phase 1 (finding management / `.recon-ignore`)

---

## Phase 3: Baseline Comparison & Trending

### Delta Reporting

Compare current scan against a previous baseline to show only what changed.

```bash
# Save baseline
kubectl recon -n production --all --offline-only --json-output baseline.json

# Compare against baseline (later)
kubectl recon -n production --all --offline-only --baseline baseline.json -o delta-report.md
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

## Phase 4: Custom Rules & Policy Engine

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

## Phase 5: In-Cluster Active Reconnaissance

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
- **Shared secret access** — test if secrets from other namespaces are accessible (e.g., via overpermissioned ClusterRoles the operator uses)
- **Operator service account impersonation** — if the operator's SA has impersonation rights, test what identities it can assume
- **Cross-namespace resource access** — test if the operator's RBAC grants read/write to resources in namespaces it shouldn't touch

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

**Depends on:** Phase 1 (finding management), Phase 3 (baseline comparison for before/after NetworkPolicy deployment)

---

## Phase 6: Agentic Penetration Testing

### Verification Agent

After identifying potential issues, have the agent attempt safe verification:

- `kubectl auth can-i` checks to verify RBAC findings
- DNS resolution of ingress hosts to confirm exposure
- Service port probing (TCP connect only, no exploitation)
- Token permission enumeration for discovered service accounts
- Each verification tagged as CONFIRMED vs POTENTIAL

### Attack Path Chaining

Chain findings into attack graphs:
- "SA X has secret-read → Pod Y mounts host docker socket → container escape path to cluster admin"
- Prioritize by exploitability, not just individual severity
- Output attack paths as structured data for agentic consumption

### Iterative Agent Loop

Agent runs initial scan → identifies gaps → decides what additional data to gather → re-analyzes:
- Finds overpermissioned SA → checks what pods use it → checks network egress → assesses exfiltration risk
- Uses Claude tool-use / ReAct pattern for multi-step reasoning

**Depends on:** MCP server (Phase 0, already built), Phase 1 (finding management), Phase 5 (active recon)

---

## Contributing

If you're interested in working on any of these features, open an issue to discuss the approach before submitting a PR. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.
