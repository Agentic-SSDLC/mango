# kubectl-recon Roadmap

## Vision

kubectl-recon is an **AI-first agentic penetration testing tool** for OpenShift/Kubernetes operators. The AI agent doesn't just report findings -- it investigates, tests hypotheses, proves exploitability, and produces deliverables indistinguishable from a senior pentester's work.

The tool exists at the intersection of three capabilities no other tool combines:

1. **Operator-specific TTPs** -- understands how operators work (CRDs, reconciliation, RBAC graphs, webhooks) and how to abuse them. Not generic K8s scanning -- operator-native pentesting.

2. **Agentic investigation loop** -- the AI doesn't receive a static scan dump. It iterates: scan -> hypothesize -> test -> adapt -> report. Each iteration refines the assessment based on what it discovers.

3. **Pentest-quality deliverables** -- reports that name specific resources, demonstrate exploitation chains with evidence, cite compliance controls, and include remediation YAML. Ready to hand to a client or auditor.

## Current State (v1.3.0)

- **48 SARIF rules** including 13 operator-specific exploitation + recon gap checks
- **16 MCP tools** for Claude agentic workflows including `test_webhooks`
- **12 attack path templates** including 4 operator-specific chains
- **11 active recon checks** with configurable port scan scope
- **10 investigation hypotheses** auto-generated from findings, ranked by realistic impact
- **Safe exploit demonstration** via `prove_exploit` with dry-run default and behavior observation
- **Structured evidence collection** across all tool calls with timestamped audit trail
- **Multi-session engagement state** with auto-save on crash, multi-cluster tracking, and investigation trail
- **Structured reports** with executive summary, evidence trail, compliance refs (NIST 800-53, FedRAMP, CIS)
- **AI analysis** via Claude (MCP, 15 tools) or Gemini (API, 2.5 Pro)
- **440 tests**, 80% coverage, ruff-enforced code quality

---

## Implemented

### Operator-Aware Scanning ✅
`--operator` discovers deployment, SA, RBAC graph, CRDs, webhooks, operand namespaces, RBAC drift, supply chain, blast radius. Scans all discovered namespaces.

### Operator Exploitation Testing ✅
CRD schema analysis for exploitable fields, exposed SA -> operator chain tracing, config injection testing, 9 SARIF rules (K8S-SEC-040 through K8S-SEC-048).

### Safe Exploit Demonstration ✅
`prove_exploit` creates test CRs, observes operator reconciliation, captures evidence, cleans up. Dry-run by default.

### Hypothesis-Driven Investigation ✅
10 hypothesis templates ranked by realistic impact. Agent generates its own hypotheses from the data. Wired into `analyze()`.

### Active Recon ✅
11 checks from inside the cluster. Configurable port scan scope (`--port-scan top1000|full|none`).

### Verification & Attack Paths ✅
Findings tagged CONFIRMED/POTENTIAL. 12 attack path templates correlating findings into exploitation sequences.

### Refactor ✅
Package split, `main()` breakup, client.py migration, constants split, ruff enforcement.

---

## Phase 3: Operator Behavior Observation -- IMPLEMENTED

**Goal:** Watch what the operator actually does, not just check static configuration.

**IMPLEMENTED**

When `prove_exploit --no-dry-run` creates a test CR, the tool now captures the full reconciliation chain:
- Operator log analysis: classifies new log lines into reconciliation triggers, credential access, errors, API references
- Full security context extraction for operator-created pods (privileged, hostNetwork, hostPID, runAsUser, capabilities, nodeName, image, ownerReferences)
- Reconciliation narrative: "Operator received VulnApp CR -> operator logged 'Reconciling' -> created Deployment -> Pod with privileged=true, hostPath=/ -> scheduled on node -> CONFIRMED"
- Webhook effectiveness testing integrated into exploit flow — batch tests all exploitable fields before per-field demonstrations
- Reports show numbered reconciliation chain, webhook validation table, and pod security context YAML block

Also implemented: audit log correlation (`correlate_audit_logs()`), multi-CR reconciliation observation (`observe_multi_cr_behavior()`).

---

## Phase 4: Evidence-First Architecture -- IMPLEMENTED

Evidence class with timestamp, action, result, status (CONFIRMED/POTENTIAL/MITIGATED/OBSERVED), finding_id, and source tool. EvidenceCollector accumulates evidence across tool calls. Wired into verify, prove_exploit, and exploit_demo. Reports include Evidence Trail section. MCP analyze() returns evidence_trail and evidence_summary.

Also implemented: evidence storage to `evidence.json` alongside engagement state, full CR YAML capture in exploit chain evidence.

---

## Phase 5: Multi-Operator Attack Surface

**Goal:** Real clusters have dozens of operators. The interesting attacks are cross-operator.

**IMPLEMENTED**

`--scan-all-operators` discovers every operator, profiles RBAC/CRDs/namespaces, finds cross-operator risks:
- Shared namespaces (privilege confusion)
- Cross-operator CRD manipulation (Operator A's SA creates Operator B's CRs)
- Multiple cluster-admin operators (compound risk)
- Cross-operator pod exec (SA token theft)
- MCP tool: `scan_all_operators()`

Also implemented: overlapping webhook configuration analysis (detects conflicting webhooks across operators). Operator knowledge base deferred — purpose inference via `PURPOSE_KEYWORDS` + `DATA_SENSITIVITY_MAP` provides sufficient offline context without the maintenance burden of a curated operator database.

---

## Phase 6: Engagement Workflow & State -- IMPLEMENTED

**Goal:** Support multi-session engagements, not just one-shot scans.

**IMPLEMENTED**

`--save-engagement` saves state to `.recon-engagement/state.json`. `--resume` loads prior state and merges new findings. Handles multi-day, multi-cluster engagements:
- Findings, evidence, attack paths, operator profiles deduplicated across sessions
- Cluster identity (context, server URL) tracked per session — switching clusters mid-engagement is handled
- Auto-saves on Ctrl-C or cluster crash so progress is never lost
- Investigation trail in reports shows session history, cluster info, hypothesis progress
- `--engagement-dir` for custom state directory

### Investigation Trail
Reports include investigation narrative: sessions table (with cluster identity when multi-cluster), hypotheses tested with results, remaining hypotheses to investigate.

Also implemented: `--auto-engage` autonomous workflow, finding evolution tracking (POTENTIAL -> CONFIRMED transitions across sessions), agent context replay (`save_agent_context()` / `format_agent_context()`).

---

## Phase 5.5: RBAC & Reconnaissance Gaps -- IMPLEMENTED

All items completed:
- Group/User subject RBAC analysis (system:authenticated, system:unauthenticated, aggregate ClusterRoles)
- Leader election & finalizer scanning
- ConfigMap content analysis (connection strings, passwords, tokens)
- DNS name squatting + search domain abuse detection (K8S-SEC-054, K8S-SEC-055)
- DNS enumeration from inside cluster (active recon check 9)
- External connection mapping with cloud service detection (AWS RDS/S3/SQS, Azure SQL/Storage, GCP)

---

## Phase 7: Operator Understanding -- IMPLEMENTED

**Goal:** Understand what the operator *does*, not just how it's configured.

**IMPLEMENTED**

Operator profile inference from multiple data sources:
- CSV metadata: `displayName`, `description`, `keywords`, `provider`, `maturity`, `links` extracted from OLM ClusterServiceVersions
- CRD field descriptions: OpenAPI schema `description` fields reveal what the operator manages
- Container image name parsing: "postgres-operator" → database category
- Environment variable analysis: `DATABASE_URL`, `KAFKA_BROKER` etc. reveal data flows
- Purpose inference maps to 10 categories (database, messaging, certificate, monitoring, logging, storage, networking, security, ci_cd, virtualization)
- Data sensitivity and business impact auto-generated: "Compromise gives access to application databases and stored credentials (operator has cluster-admin privileges)"
- Operator Profile section in both markdown and ASCII reports
- Profile included in MCP `analyze()` and `scan_operator()` responses for AI context
- Non-OLM operators still get profiles inferred from image name, env vars, and CRD fields

Also implemented: container image label/annotation extraction from deployment and pod metadata, data flow mapping (`map_data_flows()` traces secret mounts, ConfigMap mounts, and env secretKeyRefs). Operator knowledge base deferred — purpose inference provides sufficient offline context; the AI path generates deeper, more current analysis without maintenance overhead.

---

## Phase 8: Post-Exploitation & Persistence -- IMPLEMENTED

**Goal:** Assess what happens after initial compromise -- can the attacker stay?

**IMPLEMENTED**

`--test-persistence` checks 4 persistence mechanisms for each operator SA:
- RBAC Persistence (K8S-SEC-056): can SA create ClusterRoleBindings for backdoor access?
- Webhook Injection (K8S-SEC-057): can SA create ValidatingWebhookConfigurations / MutatingWebhookConfigurations?
- Subscription Tampering (K8S-SEC-058): can SA modify OLM Subscriptions for supply chain attack?
- HostPath Persistence (K8S-SEC-059): writable hostPath mounts to sensitive directories (/, /etc, /root, /var)?

All checks use `auth_can_i` (safe, read-only) by default. Results with evidence in report and MCP response. 2 new attack path templates for RBAC backdoor and webhook injection chains.

`--baseline previous.json` compares current scan against a prior JSON result:
- Fingerprints findings by rule_id + namespace + pod prefix (survives pod hash changes)
- Shows fixed, new, unchanged findings with severity breakdown
- Report includes remediation validation section

MCP tool: `test_persistence(operator_name, dry_run=True)`

Also implemented: live persistence testing (creates/cleans test CRB and webhook with `--no-dry-run`), re-verification of fixed findings in `--baseline` (confirms fix via `auth can-i` and pod spec checks).

---

## Ongoing: Production Readiness

Required for adoption. Runs in parallel with agentic phases.

### Finding Lifecycle
- `--baseline previous.json` compares against prior scan (new/fixed/unchanged)
- `.recon-ignore` for acknowledged findings with tracker refs and expiry
- `--fail-on` only triggers on new unacknowledged findings

### Issue Tracker Integration
- Save scan results to JIRA/GitHub Issues as audit artifacts
- Link findings to risk acceptance tickets
- CI/CD mode: create/update issue silently

### Custom Rules & Policy Engine
- `.recon-policy.yaml` for organization-specific checks
- OPA/Rego integration for complex policy logic
- AI-informed rule development from novel AI findings

### Packaging & Distribution
- PyPI package with versioning
- Containerized version for CI/CD
- oc plugin registry submission

---

## Low Priority

### Project Rename
`kubectl-recon` doesn't reflect the full scope. Candidates: `operator-audit`, `opsec`, `opscan`.

### Image CVE Awareness
Note which operator/workload images are running and their versions. Don't replicate full CVE scanning (defer to Trivy/Grype), but:
- Flag images with no digest pinning as supply chain risk (already done)
- Suggest: "Run `trivy image <image>` to check for known CVEs"
- If Trivy is available in PATH, optionally run it and include results

### Per-Finding Timestamps
Add timestamps to individual evidence items for audit trail:
- When each finding was discovered
- When each verification was performed
- When each exploit test was executed

### Advanced Active Recon
- mTLS enforcement verification
- etcd probing
- Service mesh sidecar detection and bypass testing
- `--recon-namespace` (deploy in different namespace)

---

## Contributing

Open an issue to discuss approach before submitting a PR. See [CONTRIBUTING.md](CONTRIBUTING.md).
