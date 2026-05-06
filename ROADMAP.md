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

Connect scan findings to JIRA for tracking remediation.

**Capabilities:**
- Auto-create JIRA tickets for new findings above a severity threshold
- Auto-close/resolve tickets when findings are remediated
- Link findings to existing tickets via `.recon-ignore` tracker field
- Bulk operations: create tickets for all untracked CRITICAL/HIGH findings
- JIRA ticket status shown in scan output (Open, In Progress, Done)

**CLI:**
```bash
kubectl recon -n production --all --offline-only --jira-project SECOPS --jira-create HIGH
```

**Configuration (`.kubectl-recon.yaml`):**
```yaml
jira:
  url: https://jira.company.com
  project: SECOPS
  auto_create_severity: HIGH
  labels: ["kubectl-recon", "security-scan"]
  assignee: security-team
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
- **Internal port scanning** — discover services reachable from the namespace (TCP connect scan, not SYN)
- **Internal TLS validation** — check certificate chains, expiry, cipher suites, and mTLS enforcement on service-to-service communication
- **DNS enumeration** — resolve internal service names, discover cross-namespace service access
- **Metadata service probing** — test access to cloud provider metadata endpoints (169.254.169.254, Azure IMDS, GCP metadata)
- **Service account token testing** — from within the pod, test what the mounted SA token can actually access via the Kubernetes API
- **Network policy enforcement verification** — attempt connections to services that should be blocked by NetworkPolicies, confirming policies are enforced (not just declared)
- **Internal endpoint fingerprinting** — identify versions/technologies on reachable services

**Recon pod spec:**
- Image: configurable, defaults to a minimal image with `curl`, `nmap`, `openssl`
- Resources: strict limits (100m CPU, 128Mi memory)
- Security: `runAsNonRoot`, drop ALL capabilities, read-only root filesystem
- Timeout: configurable, defaults to 60 seconds
- Cleanup: `--restart=Never` + `activeDeadlineSeconds` ensures cleanup even on crash

**Safety controls:**
- `--dry-run` flag to show the pod spec without deploying
- No exploitation — only TCP connect, DNS, and HTTP/TLS probes
- Audit log entry: the pod creation is logged in cluster audit logs
- Requires explicit `--active-recon` flag (never runs by default)
- Optional `--recon-namespace` to deploy in a separate namespace from the target

**New SARIF rules:**
- K8S-SEC-020: `MetadataServiceAccessible` — cloud metadata endpoint reachable from pod
- K8S-SEC-021: `WeakInternalTLS` — expired certs, weak ciphers, no mTLS on internal services
- K8S-SEC-022: `NetworkPolicyBypass` — connections succeed that NetworkPolicies should block
- K8S-SEC-023: `ExcessiveServiceAccountPermissions` — SA token has more access than expected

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
