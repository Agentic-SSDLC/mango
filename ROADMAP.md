# kubectl-recon Roadmap

## Vision

kubectl-recon is an **AI-first agentic penetration testing tool** for OpenShift/Kubernetes operators. The AI agent doesn't just report findings -- it investigates, tests hypotheses, proves exploitability, and produces deliverables indistinguishable from a senior pentester's work.

The tool exists at the intersection of three capabilities no other tool combines:

1. **Operator-specific TTPs** -- understands how operators work (CRDs, reconciliation, RBAC graphs, webhooks) and how to abuse them. Not generic K8s scanning -- operator-native pentesting.

2. **Agentic investigation loop** -- the AI doesn't receive a static scan dump. It iterates: scan -> hypothesize -> test -> adapt -> report. Each iteration refines the assessment based on what it discovers.

3. **Pentest-quality deliverables** -- reports that name specific resources, demonstrate exploitation chains with evidence, cite compliance controls, and include remediation YAML. Ready to hand to a client or auditor.

Every feature on this roadmap serves one or more of these three pillars.

## Current State (v1.2.0)

- **42 SARIF rules** including 9 operator-specific exploitation checks (CR privilege escalation, CRD schema analysis, exposed SA -> operator chain tracing, config injection)
- **13 MCP tools** for Claude agentic workflows including `test_operator_escalation`
- **12 attack path templates** including 4 operator-specific chains
- **11 active recon checks** from inside the cluster (metadata, egress, kubelet, cross-namespace, CR creation, config writability, operator pod exec)
- **Structured reports** with executive summary, grouped findings, remediation YAML, compliance references (NIST 800-53, FedRAMP, CIS, NSA/CISA)
- **AI analysis** via Claude (MCP, 13 tools) or Gemini (API, 2.5 Pro)
- **Pipeline integration** via `--fail-on`, SARIF, JSON output
- **239 tests**, 76% coverage, ruff-enforced code quality

---

## Phase 1: Safe Exploit Demonstration

**Goal:** Move from "this is misconfigured" to "here's proof it's exploitable."

### CR Exploitation Proof-of-Concept
When the scanner finds an exploitable CRD field (K8S-SEC-040-044), offer to safely demonstrate the exploit:
- Create a minimal test CR with the exploitable field set (e.g., `privileged: true`)
- Observe whether the operator reconciles it (creates the privileged pod)
- Capture evidence: the created pod's spec showing the privileged container
- Clean up the test CR and any created resources immediately
- Report the full chain with evidence: "Created VulnApp CR -> operator created pod with privileged: true -> confirmed exploitable"

**Safety:** `--safe-exploit` flag required. Dry-run preview by default. Test CRs use unique names with `recon-test-` prefix. Cleanup runs in a `finally` block. The agent must confirm before executing.

**MCP tool:** `prove_cr_exploit(operator_name, crd_name, field, value)` -- Claude can call this to demonstrate the exploit and incorporate evidence into the report.

### SA Token Capability Testing
When the scanner finds an exposed SA with broad permissions (K8S-SEC-047-048):
- Use the SA token to actually list accessible resources (not just `auth can-i`)
- Report what's readable: "SA `default` in `vuln-workloads` can read 47 secrets across 3 namespaces"
- Capture secret names (not values) as evidence

### Metadata Service Evidence
When active recon confirms metadata service access (K8S-SEC-020):
- Fetch the actual IAM role name/ARN
- Report the attached permissions
- "Metadata service accessible -- IAM role `arn:aws:iam::123456:role/node-role` with S3 read access"

---

## Phase 2: Hypothesis-Driven Investigation

**Goal:** Make the AI agent think like a pentester, not a scanner.

### Investigation Playbooks
Provide the agent with operator-specific investigation strategies, not just a generic framework. When the agent sees certain finding patterns, suggest specific follow-up actions:

| Pattern Found | Hypothesis | Test Action |
|---------------|-----------|-------------|
| Operator has cluster-admin + CRD with image field | Supply chain attack via CR | `prove_cr_exploit` with attacker-controlled image |
| Exposed pod SA can create CRs + operator has no webhooks | Unvalidated CR injection | Create test CR with dangerous fields |
| Operator watches ConfigMap + non-operator SA can update it | Config injection -> behavior change | Modify ConfigMap, check operator logs for config reload |
| Multiple operators share a namespace | Cross-operator privilege confusion | Test if operator A's SA can manipulate operator B's CRDs |
| Operator has RBAC drift (undeclared permissions) | Shadow privileges beyond CSV declaration | Test the undeclared permissions specifically |

### Adaptive Investigation Flow
The MCP `analyze()` response should include not just the analysis framework but also a **hypothesis list** specific to the findings. Claude should be able to:
1. Pick the highest-value hypothesis
2. Call the appropriate tool to test it
3. Update the hypothesis based on results
4. Move to the next hypothesis or drill deeper
5. Stop when sufficient evidence is gathered

### Investigation Context Passing
Add a `context` parameter to MCP tools so Claude can carry state:
- `analyze()` returns findings + hypotheses
- `test_operator_escalation(context=...)` receives which findings to focus on
- `prove_cr_exploit(context=...)` receives the specific chain to demonstrate
- The final report cites the investigation trail

---

## Phase 3: Multi-Operator Attack Surface

**Goal:** Real clusters have dozens of operators. The interesting attacks are cross-operator.

### Cluster-Wide Operator Census
`--scan-all-operators` discovers every operator in the cluster, maps their combined RBAC graph, and identifies:
- Operators sharing namespaces (privilege confusion)
- Operators whose SAs can manipulate each other's CRDs
- Overlapping webhook configurations (bypass opportunities)
- Combined blast radius across all operators

### Cross-Operator Escalation Chains
New attack path templates for multi-operator scenarios:
- Operator A's operand namespace contains Operator B's CRDs -> chain through both
- Operator A's SA can modify Operator B's ConfigMap -> indirect control
- Shared namespace with multiple operator SAs -> lateral movement between operators

### Operator Knowledge Base
Build a database of known operator patterns and their specific attack surfaces:
- Prometheus/Alertmanager: PromQL injection, silence creation, federation exposure
- Cert-manager: Certificate issuance abuse, webhook bypass
- ArgoCD: GitOps credential theft, application injection
- OLM-managed: Subscription manipulation, catalog source poisoning
- Database operators: Credential extraction, backup exfiltration

The agent uses this knowledge to ask smarter questions about each operator it encounters.

---

## Phase 4: Engagement Workflow

**Goal:** Guide the agent through a complete pentest engagement, not just scanning.

### Pentest Phases
Structure the agentic workflow around real engagement phases:

1. **Reconnaissance** -- `analyze()` + `recon()` + `scan_operator()` -> build target map
2. **Initial Access** -- identify the most promising entrypoint (exposed pod with exploitable SA)
3. **Privilege Escalation** -- `test_operator_escalation()` + `prove_cr_exploit()` -> demonstrate escalation
4. **Lateral Movement** -- `active_recon()` -> test cross-namespace access, cross-operator chains
5. **Persistence** -- identify how an attacker would maintain access (RBAC manipulation, webhook injection)
6. **Impact Assessment** -- what data/systems are accessible from the escalated position
7. **Reporting** -- produce the final deliverable with evidence from each phase

### Engagement State Management
Save engagement state to disk so the agent can resume across sessions:
- `.recon-engagement/` directory with findings, evidence, and investigation trail
- `--resume` flag picks up where the last session left off
- Supports multi-session engagements (day 1: recon, day 2: exploitation, day 3: reporting)

### Automated Engagement Mode
`--auto-engage` runs the full engagement workflow autonomously:
- Agent scans, identifies highest-value targets, tests escalation paths, gathers evidence
- Produces a complete pentest report with investigation trail
- Human reviews the report and evidence, not the investigation process

---

## Ongoing: Production Readiness

These are requirements that run in parallel with the agentic capability phases. They don't differentiate the tool, but they're necessary for real-world adoption.

### Finding Lifecycle (target: alongside Phase 1)
Combine finding management and baseline comparison into one feature:
- `--baseline previous.json` compares against prior scan, flags new/fixed/unchanged
- `.recon-ignore` adds the human layer: reason, tracker reference, expiry
- `--fail-on` only triggers on new unacknowledged findings
- Expired acknowledgments automatically resurface

### Issue Tracker Integration (target: alongside Phase 2)
- Save scan results to JIRA/GitHub Issues as audit artifacts
- Link findings to risk acceptance tickets
- CI/CD mode: create/update issue silently, return issue key

### Custom Rules & Policy Engine
- `.recon-policy.yaml` for organization-specific checks
- OPA/Rego integration for complex policy logic
- AI-informed rule development: when AI finds novel issues, capture as candidate rules

### Packaging & Distribution
- PyPI package with proper versioning
- Containerized version for CI/CD
- Helm chart for cluster-resident deployment
- oc plugin registry submission

---

## Low Priority

### Project Rename
`kubectl-recon` doesn't reflect the full scope. Candidates: `operator-audit`, `opsec`, `opscan`.

### Advanced Active Recon
- mTLS enforcement verification
- etcd probing
- Service mesh sidecar bypass testing
- `--recon-namespace` (deploy in different namespace)

---

## Contributing

Open an issue to discuss approach before submitting a PR. See [CONTRIBUTING.md](CONTRIBUTING.md).
