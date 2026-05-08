# kubectl-recon Roadmap

## Vision

kubectl-recon is an **AI-first agentic penetration testing tool** for OpenShift/Kubernetes operators. The AI agent doesn't just report findings -- it investigates, tests hypotheses, proves exploitability, and produces deliverables indistinguishable from a senior pentester's work.

The tool exists at the intersection of three capabilities no other tool combines:

1. **Operator-specific TTPs** -- understands how operators work (CRDs, reconciliation, RBAC graphs, webhooks) and how to abuse them. Not generic K8s scanning -- operator-native pentesting.

2. **Agentic investigation loop** -- the AI doesn't receive a static scan dump. It iterates: scan -> hypothesize -> test -> adapt -> report. Each iteration refines the assessment based on what it discovers.

3. **Pentest-quality deliverables** -- reports that name specific resources, demonstrate exploitation chains with evidence, cite compliance controls, and include remediation YAML. Ready to hand to a client or auditor.

## Current State (v1.2.0)

- **48 SARIF rules** including 13 operator-specific exploitation + recon gap checks
- **15 MCP tools** for Claude agentic workflows including `test_webhooks`
- **12 attack path templates** including 4 operator-specific chains
- **11 active recon checks** with configurable port scan scope
- **10 investigation hypotheses** auto-generated from findings, ranked by realistic impact
- **Safe exploit demonstration** via `prove_exploit` with dry-run default and behavior observation
- **Structured evidence collection** across all tool calls with timestamped audit trail
- **Structured reports** with executive summary, evidence trail, compliance refs (NIST 800-53, FedRAMP, CIS)
- **AI analysis** via Claude (MCP, 15 tools) or Gemini (API, 2.5 Pro)
- **339 tests**, 80% coverage, ruff-enforced code quality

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

## Phase 3: Operator Behavior Observation

**Goal:** Watch what the operator actually does, not just check static configuration.

**Impact: CRITICAL -- this is the difference between "this field exists" and "here's what the operator did with it"**

### Reconciliation Monitoring
When `prove_exploit` creates a test CR:
- Capture operator pod logs before, during, and after CR creation
- Watch for new pods, deployments, services, or secrets created by the operator
- Record the sequence of API calls the operator makes (via audit log or event watching)
- Report: "Operator received CR -> created Deployment -> created Pod with privileged: true -> pod scheduled on node-1"

### Webhook Effectiveness Testing
We list webhooks but never test if they actually block anything:
- Create a test CR with dangerous fields and check if the admission webhook rejects it
- If rejected: "Webhook `validate-vulnapp` correctly blocks privileged=true -- MITIGATED"
- If accepted: "Webhook exists but does not validate security-critical fields -- VULNERABLE"
- Test with multiple field combinations to find what's validated vs what's not

### Operator Log Analysis During Exploitation
- Capture operator logs during `prove_exploit` to understand internal behavior
- Look for: credential access, API calls to other namespaces, secret reads, RBAC checks
- Correlate log entries with the created resources to build the full reconciliation trace

---

## Phase 4: Evidence-First Architecture -- IMPLEMENTED

Evidence class with timestamp, action, result, status (CONFIRMED/POTENTIAL/MITIGATED/OBSERVED), finding_id, and source tool. EvidenceCollector accumulates evidence across tool calls. Wired into verify, prove_exploit, and exploit_demo. Reports include Evidence Trail section. MCP analyze() returns evidence_trail and evidence_summary.

**Not yet implemented:**
- Evidence storage to disk (`.recon-evidence/` directory for multi-session engagements)
- Full CR YAML capture in exploit chain evidence

---

## Phase 5: Multi-Operator Attack Surface

**Goal:** Real clusters have dozens of operators. The interesting attacks are cross-operator.

**Impact: HIGH -- finds attack paths invisible to single-operator analysis**

### Cluster-Wide Operator Census
`--scan-all-operators` discovers every operator, maps combined RBAC:
- Operators sharing namespaces (privilege confusion)
- Operators whose SAs can manipulate each other's CRDs
- Overlapping webhook configurations (bypass opportunities)
- Combined blast radius across all operators

### Cross-Operator Escalation Chains
- Operator A's operand namespace contains Operator B's CRDs -> chain through both
- Operator A's SA can modify Operator B's ConfigMap -> indirect control
- Shared namespace with multiple operator SAs -> lateral movement

### Operator Knowledge Base
Known operator patterns and technology-specific attack surfaces:
- Prometheus/Alertmanager: PromQL injection, silence creation, federation exposure
- Cert-manager: Certificate issuance abuse, webhook bypass
- ArgoCD: GitOps credential theft, application injection
- Database operators: Credential extraction, backup exfiltration
- OLM-managed: Subscription manipulation, catalog source poisoning

---

## Phase 6: Engagement Workflow & State

**Goal:** Support multi-session engagements, not just one-shot scans.

**Impact: HIGH -- enables real pentest workflows that span hours or days**

### Engagement State Management
Save engagement state to disk:
- `.recon-engagement/` directory with findings, evidence, investigation trail
- `--resume` flag picks up where the last session left off
- Track which hypotheses were tested, which findings were confirmed
- Agent context carries across sessions

### Investigation Trail
The final report includes the investigation narrative:
- Which hypotheses were tested and in what order
- What tool calls were made and what they returned
- How findings evolved from POTENTIAL to CONFIRMED
- What the agent tried that didn't work (negative findings are valuable)

### Automated Engagement Mode
`--auto-engage` runs the full workflow autonomously:
- Recon -> initial access identification -> escalation testing -> evidence capture -> report
- Human reviews the deliverable, not the investigation process

---

## Phase 5.5: RBAC & Reconnaissance Gaps

**Goal:** Cover the blind spots in current scanning that a thorough pentester would check.

**Impact: HIGH -- these are common misconfigurations that our scanner currently misses**

### Group/User Subject RBAC Analysis
Currently we only trace ServiceAccount subjects in RoleBindings. Missing:
- Group bindings (e.g., `system:authenticated` bound to a ClusterRole gives every authenticated user elevated access)
- User bindings (specific users with dangerous roles)
- Aggregate ClusterRoles (roles composed via label selectors)
This is a common misconfiguration -- broad group bindings are often left from debugging and forgotten.

### Leader Election & Finalizer Abuse
Operator-specific disruption attacks:
- Check for Lease objects used by the operator for leader election -- can they be deleted to cause split-brain?
- Check for finalizers on CRs -- can an attacker add a finalizer to block namespace deletion?
- Check for finalizers on the operator's own resources -- deletion blocking as DoS

### ConfigMap Content Analysis
We list ConfigMaps but don't analyze their content:
- Connection strings (database URLs, API endpoints)
- Feature flags that control security behavior
- Credentials stored in ConfigMaps instead of Secrets
- Paths and endpoints that reveal architecture

### DNS Name Squatting Detection ✅
Scans pod env vars, ConfigMap values, and container commands for short DNS service references
(e.g., `redis:6379` instead of `redis.namespace.svc.cluster.local:6379`). Flags when no
service with that name exists in the calling pod's namespace -- an attacker can create one
to intercept traffic. 2 new SARIF rules (K8S-SEC-054, K8S-SEC-055), hypothesis H-011.

### DNS Enumeration from Inside Cluster
Add to active recon: discover internal services via DNS that aren't visible from RBAC:
- Resolve `*.svc.cluster.local` patterns
- Discover services in namespaces the recon pod can't list via API
- Find headless services and StatefulSet endpoints

### External Connection Mapping
Map what external services the operator connects to:
- Parse env vars for database URLs, API endpoints, cloud service endpoints
- Analyze ConfigMap values for external hostnames
- Check egress NetworkPolicies for allowed destinations
- Report: "This operator connects to RDS endpoint X, S3 bucket Y, and API Z"

---

## Phase 7: Operator Understanding

**Goal:** Understand what the operator *does*, not just how it's configured.

**Impact: MEDIUM -- enables business-impact assessment and smarter hypotheses**

### Operator Purpose Inference
Extract context about what the operator manages:
- CSV `description`, `displayName`, `keywords` from OLM metadata
- Container image labels and annotations
- CRD field names and descriptions (infer: "this manages databases" from fields like `databaseSize`, `backupSchedule`)
- Mounted ConfigMaps/Secrets (infer: "this connects to external APIs" from API key mounts)

### Business Impact Assessment
Map technical findings to business impact:
- "This operator manages PostgreSQL databases -- compromise means customer data breach"
- "This operator handles TLS certificates -- compromise means MitM on all internal traffic"
- Impact rating beyond CRITICAL/HIGH/MEDIUM -- actual business consequence

### Data Flow Mapping
Trace what data flows through the operator:
- What secrets does the operator read and what does it do with them?
- What external endpoints does it connect to?
- What data do the operand workloads handle?

---

## Phase 8: Post-Exploitation & Persistence

**Goal:** Assess what happens after initial compromise -- can the attacker stay?

**Impact: MEDIUM -- completes the pentest lifecycle**

### Persistence Mechanism Testing
After demonstrating escalation, test persistence:
- Can the attacker create backdoor ClusterRoleBindings that survive operator restart?
- Can they inject a webhook that intercepts future deployments?
- Can they modify the operator's Subscription to auto-deploy a backdoored update?
- Can they write to hostPath and survive pod deletion?

### Remediation Validation
After a fix is applied, re-scan to confirm:
- `--baseline previous.json` shows the finding is gone
- The webhook now blocks the dangerous CR fields
- The SA permissions have been reduced
- Before/after comparison in the report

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
