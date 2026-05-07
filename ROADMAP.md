# kubectl-recon Roadmap

## Vision

kubectl-recon serves two audiences with one tool:

1. **Penetration testers** — aids manual pentesting by automating reconnaissance, mapping attack surfaces, and generating actionable findings with compliance context. A pentester points it at an operator and gets a prioritized list of what to investigate first, with attack scenarios and commands ready to run.

2. **Agentic workflows** — runs autonomously in CI/CD pipelines and AI-driven security assessments. Structured output (JSON, SARIF, MCP tools) enables AI agents to consume findings, chain attack paths, and prioritize what requires human attention. The tool handles the breadth; the human focuses on depth.

Every feature across all phases is designed to work in both modes. CLI flags and markdown reports serve the human pentester. JSON output, MCP tools, and exit codes serve the agent. The goal is to automate identification of low-hanging fruit and surface the highest-value targets for manual testing — so pentesters spend their limited engagement time on exploitation and validation, not enumeration.

## Current State (v1.1.0)

OpenShift/Kubernetes security scanner with:
- **33 SARIF rules** (K8S-SEC-001 through K8S-SEC-033) covering pod security, RBAC, network policies, PSA, SCC, operator SA permissions, and active recon
- **All checks run by default** — `--checks`/`--skip` for granular control
- **Operator-aware scanning** — `--operator <name>` discovers all namespaces, maps RBAC, detects drift, assesses blast radius
- **Active in-cluster recon** — `--active-recon` deploys ephemeral pod for metadata probing, egress testing, port scanning, TLS validation
- **AI analysis** — Claude (via MCP plugin, 12 tools including `analyze`) or Gemini (via API)
- **Compliance mapping** — NIST 800-53, FedRAMP, CIS, NSA/CISA with offline reference database
- **Output formats** — `--format {markdown,json,sarif,all}` with nmap-style `-o basename` for all formats
- **Pipeline gating** — `--fail-on {CRITICAL,HIGH,MEDIUM,LOW}` exits with code 2
- **OpenShift-first** — prefers `oc`, supports SCCs, OLM CSVs, Routes

---

## Implemented Features

### Operator-Aware Scanning (was Phase 1) ✅

`--operator <name>` discovers the operator's Deployment, ServiceAccount, RBAC graph, CRDs, webhooks, operand namespaces, RBAC drift (CSV vs actual), supply chain assessment, and blast radius. Scans all discovered namespaces. Works with `--target-brief` for operator-scoped attack surface mapping.

**Not yet implemented from original plan:**
- `--map-access` as standalone flag (access mapping is always included with `--operator`)
- `--use-csv` flag (CSV is auto-detected)
- Privilege escalation via CR creation analysis
- Operand security posture comparison (operator vs operand privilege levels)
- Operator dependency chain analysis

### In-Cluster Active Recon (was Phase 6) ✅

`--active-recon` deploys an ephemeral pod and runs 8 checks: metadata service probing, SA token permissions, egress testing, kubelet API probing, cross-namespace access, TLS validation, plaintext service detection, undeclared open port scanning. `--dry-run` previews without deploying.

**Not yet implemented from original plan:**
- mTLS enforcement verification
- etcd probing
- Service mesh sidecar detection and bypass testing
- Operator-specific lateral movement checks (leader election, finalizer abuse, config injection, reconciliation trigger testing)
- `--recon-namespace` (deploy in different namespace from target)
- `--active-recon-scope` (limit check categories)

### RBAC Scanning ✅

`scan_rbac()` checks for cluster-admin bindings, wildcard RBAC roles, SA secret access, pod exec permissions, and escalation verbs (bind/impersonate/escalate). SARIF rules K8S-SEC-030-033.

### Claude Code Plugin (MCP Server) ✅

12 tools: scan_pods, scan_logs, check_events, scan_network_policies, scan_rbac, recon, get_cluster_info, full_scan, analyze, scan_operator, active_recon, verify. The `analyze` tool provides the same compliance context and analysis framework as the Gemini prompt for report parity, plus attack path chaining.

### Agentic Penetration Testing (was Phase 5) ✅

- **Verification Agent** (`--verify`): tags findings as CONFIRMED/POTENTIAL using `oc auth can-i` and pod spec checks at runtime
- **Attack Path Chaining** (`--attack-paths`): correlates findings into exploitation sequences with 8 templates (container escape, network pivoting, secret exfiltration, RBAC escalation, lateral movement, operator RBAC manipulation, metadata credential theft)
- **Operator Availability & Resilience**: checks replica count, PDB, resource limits, liveness/readiness probes on operator deployments
- **Iterative Agent Loop**: MCP `analyze` tool includes investigation guidance for Claude to iterate (analyze → verify → active_recon → report)

---

## Refactor ✅

- **Package split** — 30+ modules across `kubectl_recon/scanners/`, `kubectl_recon/analysis/`, `kubectl_recon/output/`
- **`main()` breakup** — extracted into `_parse_args()`, `_run_list_operators()`, `_run_operator_scan()`, `_run_offline_scan()`, `_run_ai_scan()`, `scan_namespace_batched()`. `main()` is now a ~250-line dispatcher.
- **Scanner → `client.py` migration** — all 45 subprocess calls centralized. Single mock patch point for tests.
- **`constants.py` split** — split into `constants.py` (50 lines), `findings.py` (296), `compliance.py` (542), `security.py` (66)
- **Code quality** — ruff linting/formatting enforced in CI. 230 tests, 75% coverage.

## Test Infrastructure: Vulnerable Operator + Mock Fixtures

Build a purpose-built vulnerable operator for integration testing and mock data generation.

**Vulnerable operator manifests** — intentionally misconfigured deployment:
- Privileged container with host path mounts (`/`, `/etc`, `/var/run/crio/crio.sock`)
- Root user, no resource limits, no liveness/readiness probes
- Overpermissioned SA with cluster-wide secret access and RBAC manipulation
- No NetworkPolicies in the namespace
- Exposed Route/Service
- Secrets in environment variables
- Multiple namespaces (operator + operand) to test cross-namespace detection
- OLM-managed with CSV for RBAC drift testing

**Mock fixtures** — capture real oc/kubectl JSON responses from the vulnerable operator:
- `fixtures/pods.json`, `fixtures/services.json`, `fixtures/clusterrolebindings.json`, etc.
- Use in unit tests via mocked subprocess calls
- Known findings to assert against (exact rule IDs, severities, counts)

**Benefits:**
- Unit test coverage jumps from 10% to 60%+ without needing a live cluster
- Integration tests have a known-good target to deploy and scan
- CI/CD can deploy the operator, run tests, tear down — fully automated
- Demo and training use case: show the tool's full capability set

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
oc recon -n production --offline-only --jira-project SECOPS

# Attach results to an existing issue
oc recon -n production --offline-only --jira-issue SECOPS-1234

# Scan and upload with a specific severity threshold for the summary
oc recon -n production --offline-only --jira-project SECOPS --jira-summary-threshold HIGH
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

**Depends on:** Phase 1 (finding management / `.recon-ignore`)

---

## Phase 3: Baseline Comparison & Trending

### Delta Reporting

Compare current scan against a previous baseline to show only what changed.

```bash
# Save baseline
oc recon -n production --offline-only --format json -o baseline.json

# Compare against baseline (later)
oc recon -n production --offline-only --baseline baseline.json -o delta-report.md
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

Allow organizations to define custom checks beyond the built-in 33 rules (K8S-SEC-001 through K8S-SEC-033).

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

---

## Agentic Pentesting Enhancements

### Proof-of-Exploit Evidence Collection
Move from "this is possible" to "here's what we got." When active recon confirms a finding, capture actual evidence:
- Metadata service: fetch and report the actual IAM role name
- SA token: show which secrets are readable, list accessible namespaces
- Egress: report the external IP reached
- Cross-namespace: list which services responded
Evidence flows directly into CONFIRMED findings in the report with timestamps and sanitized command output.

### Credential Testing
When secrets are found in env vars or SA tokens have broad permissions, test what they actually unlock:
- SA token: can it read secrets in other namespaces? List the accessible ones.
- Database credentials in env vars: can they connect? (safe connectivity test only)
- API tokens: what endpoints do they authenticate to?
- Cloud IAM credentials from metadata: what role/permissions are attached?

### Multi-Step Agent Memory
Enable Claude's agentic loop to carry context across tool calls:
- Findings from `analyze()` inform what `verify()` checks
- Verification results inform what `active_recon()` tests
- Active recon evidence feeds back into the final report
- Provide a `context` parameter on MCP tools so Claude can pass state between calls

### Advanced Active Recon Checks
- mTLS enforcement verification
- etcd probing
- Service mesh sidecar detection and bypass testing
- `--recon-namespace` (deploy recon pod in a different namespace from target)
- `--active-recon-scope` (limit check categories)

---

## Low Priority

### AI-Informed Rule Development

When AI analysis (Gemini or Claude) discovers security issues that the offline scanners don't catch, capture those as candidates for new offline rules.

**Problem:** Offline scanners check a fixed set of 33 rules. AI models reviewing raw resource YAML may spot issues that don't match any existing rule — novel misconfigurations, unusual RBAC patterns, or organization-specific anti-patterns. These insights are lost when the session ends.

**Approach:**
- Give Claude (MCP) access to raw cluster resource JSON alongside structured findings, matching what Gemini already receives
- When AI identifies a finding not covered by an existing K8S-SEC rule, flag it as a "candidate rule" in the report
- Accumulate candidate rules across scans — if the same pattern appears repeatedly, promote it to a new offline rule
- Cost efficiency: offline scanners handle the known checks (cheap, deterministic), AI only reviews areas where offline rules don't exist (targeted, smaller context window)
- Consider a `--ai-review-only` mode that skips offline scans and sends raw resources directly to AI for novel issue discovery

**Depends on:** Phase 4 (Custom Rules) — candidate rules could be expressed in the same `.recon-policy.yaml` format.

### Project Rename

The name `kubectl-recon` no longer reflects the tool's full scope. "Recon" implies reconnaissance, but the tool now does security scanning, RBAC analysis, compliance mapping, runtime verification, attack path chaining, and pipeline gating. Candidates:

- **`operator-audit`** — formal security assessment, aligns with compliance focus
- **`operator-sec`** — shorter, security-focused
- **`opscan`** — operator + scan

Renaming touches every file, doc, example, MCP server name, and plugin installation path. Not urgent — the tool works fine under the current name.

---

## Contributing

If you're interested in working on any of these features, open an issue to discuss the approach before submitting a PR. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.
