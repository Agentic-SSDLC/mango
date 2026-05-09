# kubectl-recon Roadmap

## Vision

kubectl-recon is an **AI-first agentic penetration testing tool** for OpenShift/Kubernetes operators. The AI agent doesn't just report findings -- it investigates, tests hypotheses, proves exploitability, and produces deliverables indistinguishable from a senior pentester's work.

The tool exists at the intersection of three capabilities no other tool combines:

1. **Operator-specific TTPs** -- understands how operators work (CRDs, reconciliation, RBAC graphs, webhooks) and how to abuse them. Not generic K8s scanning -- operator-native pentesting.

2. **Agentic investigation loop** -- the AI doesn't receive a static scan dump. It iterates: scan -> hypothesize -> test -> adapt -> report. Each iteration refines the assessment based on what it discovers.

3. **Pentest-quality deliverables** -- reports that name specific resources, demonstrate exploitation chains with evidence, cite compliance controls, and include remediation YAML. Ready to hand to a client or auditor.

## Current State (v1.4.0)

- **56 SARIF rules** with compliance mapping (NIST 800-53, FedRAMP, CIS, NSA/CISA)
- **17 MCP tools** for Claude agentic workflows
- **14 attack path templates** including persistence chains
- **26 active recon checks** (8 network + 15 privesc/runtime on target pods + 3 operator-specific)
- **10 investigation hypotheses** auto-generated from findings, ranked by realistic impact
- **PTES-aligned reports** with scope & methodology, executive summary, compliance mapping, remediation roadmap
- **Safe exploit demonstration** via `prove_exploit` with reconciliation tracing and behavior observation
- **Persistence testing** (RBAC backdoors, webhook injection, subscription tampering, hostPath)
- **Operator understanding** (purpose inference, data flow mapping, business impact assessment)
- **Multi-session engagement state** with auto-save on crash, multi-cluster tracking, finding evolution, and notes
- **Managed platform detection** (ROSA, ARO, AWS, Azure, GCP)
- **Workflow aliases** (`--quick`, `--full`, `--exploit`, `--auto-engage`)
- **Remediation validation** (`--baseline` with re-verification of fixed findings)
- **AI analysis** via Claude (MCP, 17 tools) or Gemini (API, 2.5 Pro) with shared PTES report structure
- **499 tests** (83% coverage), ruff-enforced code quality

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

## Next: Adoption & Polish

### Finding Lifecycle & Acknowledgement

**Impact: HIGH — makes repeat assessments practical**

- `.recon-ignore` file for acknowledged findings with tracker references and expiry dates
- `--fail-on` only triggers on new unacknowledged findings (currently triggers on all)
- Finding deduplication across runs — same finding reported differently across namespaces counted once

### Container Privilege Escalation Scanning -- IMPLEMENTED

**linPEAS-style checks from inside the cluster**

Privesc checks run inside TARGET pods (operator, workloads) via exec, not the recon pod:
- SUID/SGID binary scan with GTFOBins cross-reference (K8S-SEC-060)
- Effective capabilities decoded from /proc/self/status bitmask (K8S-SEC-061)
- Writable sensitive paths: cron, sudoers, SSH, systemd (K8S-SEC-062)
- Container runtime socket detection: Docker, CRI-O, containerd (K8S-SEC-063)
- Kernel version reporting for CVE lookup
- Credential environment variable exposure

**Not yet implemented:**
- Dynamic CVE correlation via OSV.dev API (future — query kernel/runtime version for known escape CVEs)

### HTML/PDF Report Output

**Impact: HIGH — client deliverable quality**

- `--format html` produces a polished, self-contained HTML report with CSS styling
- Optional PDF generation via weasyprint or similar
- Collapsible sections for detailed findings
- Embedded Mermaid diagram rendering
- Print-friendly layout for client deliverables

### Packaging & Distribution

**Impact: HIGH — adoption**

- PyPI package (`pip install kubectl-recon`)
- Containerized version for CI/CD (`podman run kubectl-recon`)
- oc plugin registry submission
- Versioned releases with changelogs

### JIRA Integration

**Impact: HIGH — required for audit workflow**

- Add progress comments to an existing JIRA issue during/after scan
- Attach report files (markdown, JSON, SARIF) to the issue
- `--jira-issue KEY-123` flag to target a specific issue
- Configurable via `.kubectl-recon.yaml`: JIRA URL, auth token

### Image CVE Scanning (Clair/Trivy)

**Impact: MEDIUM — fills the CVE gap**

- Auto-detect available scanner: Clair (`clairctl`) preferred for OpenShift/Quay environments, Trivy as fallback
- `--cve-scan` flag to enable, `--cve-scanner clair|trivy|auto` to override
- Include CVE summary in report (critical/high counts, not full scanner output)
- Flag images with known container escape CVEs (highest value — Dirty Pipe, runc, CRI-O)
- Clair is natural fit for Red Hat ecosystem (ships with Quay); Trivy works anywhere

### Config File Profiles

**Impact: MEDIUM — power user UX**

Extend `.kubectl-recon.yaml` to support scan presets:
```yaml
profiles:
  quick:
    checks: [recon]
    offline_only: true
    target_brief: true
  segmentation:
    checks: [network, active]
    active_recon: true
  full:
    verify: true
    attack_paths: true
    target_brief: true
defaults:
  parallel_workers: 20
  format: all
```
Use with: `oc recon --profile segmentation -n production`

### Interactive Mode / REPL

**Impact: MEDIUM — power user workflow**

- `--interactive` mode for running checks one at a time
- See results immediately, decide what to probe next
- Tab completion for check names, namespaces, operators
- History across sessions

---

## Lower Priority

### Custom Rules & Policy Engine
- `.recon-policy.yaml` for organization-specific checks
- OPA/Rego integration for complex policy logic

### Safe Privesc Demonstration

**Impact: MEDIUM — proves vectors are exploitable, not just present**

Runtime privesc checks (SUID, capabilities, writable paths, escape vectors) are auto-tagged CONFIRMED since they come from exec inside target pods. But they don't PROVE the vector works — only that the conditions exist. Safe demonstration options:
- Demonstrate `ss` finds undeclared ports vs declared containerPorts
- Demonstrate capability decode matches pod spec declarations
- Demonstrate writable path allows file creation (create + delete test file)
- Destructive demos (writing /etc/passwd, using SUID, cgroup escape) stay as guidance only

### Additional Security Checks

**Impact: MEDIUM — fills gaps identified in OWASP K8s Top 10 / CIS audit**

Checks an expert pentester would expect that we don't yet perform:
- API server audit logging enabled (`oc get apiserver cluster` — is audit policy configured?)
- Secret encryption at rest (`spec.encryption` on apiserver resource)
- Admission controller enforcement (are PSA/webhooks actually enforcing, not just configured?)
- Impersonation permission analysis (specific `impersonate` verb, not just generic escalation)
- Cloud workload identity validation (ROSA STS role trust relationships, ARO managed identity)
- World-writable files in target containers (`find / -perm -o+w -type f`)
- Sudo/sudoers configuration inside target pods

### Managed Control Plane Security

**Impact: HIGH — kube-bench can't run on ROSA/ARO managed control planes**

On managed clusters (ROSA, ARO), the attack surface shifts from "compromise the node" to "abuse the managed service configuration." These are all API-queryable without node access.

**Control plane configuration checks:**
- API server audit logging enabled and shipped (`oc get apiserver cluster`)
- OAuth provider configuration (insecure providers, token lifetimes)
- API server public accessibility vs VPN restriction
- Encryption at rest status (`spec.encryption`)
- Proxy configuration and egress restrictions
- Ingress controller TLS configuration
- Console/OAuth server exposure without MFA

**Managed service attack scenarios (auth_can_i checks on operator/workload SAs):**
- OAuth client injection — can SA create OAuthClients to harvest user tokens?
- MachineConfig tampering — can SA modify MachineConfig to plant SSH keys/cron on nodes at next reboot?
- ClusterVersion/channel manipulation — can SA force a downgrade or change update channel?
- Alertmanager suppression — can SA create Silences to hide ongoing compromise?
- Ingress controller abuse — can SA modify IngressController, add wildcard certs, change default backend?
- Image registry redirect — can SA modify `image.config.openshift.io/cluster` to add insecure registries?
- Infrastructure resource modification — can SA change cloud provider settings?
- Monitoring injection — can SA modify PrometheusRule/ServiceMonitor to scrape credentials?

**Control plane node isolation checks:**
- Are any workload pods scheduled on control plane nodes? (pod.spec.nodeName on master-labeled nodes)
- Do any pods have tolerations for `node-role.kubernetes.io/master` (or wildcard tolerations)?
- Active test: can we schedule a pod onto a control plane node? (try deploying with master toleration + nodeSelector — proves taint enforcement)
- On managed clusters (ROSA/ARO) this should be impossible — finding it means a serious misconfiguration

**Cloud-specific identity checks (deeper integration):**
- ROSA STS role trust policy analysis — is trust too broad (any SA can assume cloud role)?
- ARO managed identity scope — is it overly permissive?
- OIDC provider trust relationship validation

### External Attack Surface Intelligence

**Impact: HIGH — saves time and reduces noise in external pentest phase**

Don't replicate Nmap/Nuclei/Burp — instead, gather intelligence from inside the cluster that makes external tools targeted. Extends `--target-brief` with an "External Attack Surface" section.

**New data to collect (not currently gathered):**
- API server public accessibility (can `/healthz` be reached without auth from internet?)
- Node external/public IPs (NodePort services are reachable on these)
- LoadBalancer actual external IPs (`.status.loadBalancer.ingress[]`)
- TLS certificate SANs/CN on Routes (what domain names are valid targets)
- OAuth metadata endpoint (`/.well-known/oauth-authorization-server`)
- Console URL (`oc get console.config.openshift.io cluster`)
- Internal image registry exposure (is it routed? can anonymous users pull?)
- Metrics endpoint exposure (Prometheus/Grafana/node-exporter via Routes)

**Scope-aware behavior:**
- Namespace/operator scope — only shows Routes/Services/Ingresses within the scoped namespaces. No cluster-wide data.
- `-A` (all namespaces) — automatically includes cluster-wide external surface (API server, console, OAuth, registry, all Routes).
- `--external-surface` flag — explicitly opt into full cluster-wide external recon regardless of scope. For when the engagement authorizes external testing beyond the namespace.

**Repackage existing data for external tools:**
- All Route/Ingress hostnames as a URL list (feed directly into Nuclei/Burp)
- NodePort services with node external IPs formatted for nmap
- LoadBalancer external IPs/hostnames

**Technology-specific unauthenticated endpoint lists:**
- Prometheus → `/api/v1/query`, `/federate`, `/metrics`, `/graph`
- Grafana → `/api/dashboards`, `/api/org`, `/login`
- Alertmanager → `/api/v1/alerts`, `/api/v1/silences`
- Console → `/oauth/authorize`, `/oauth/token`
- Each with specific probe commands, not generic OWASP checklists

**Output formats for external tools:**
- Hostname list (one per line for Nuclei/ffuf/gobuster)
- IP:port list for nmap
- URL list for Burp Suite import
- Markdown table for the report

### Additional Compliance Frameworks

**Impact: MEDIUM — required for client-facing audit deliverables**

Add PCI-DSS, HIPAA, and SOC2 control mappings to existing `COMPLIANCE_MAP` infrastructure. No new code needed — just data entries mapping existing SARIF rules to additional framework controls. Already have NIST 800-53, FedRAMP, CIS, and NSA/CISA.

**Out of scope (complementary tools):**
- Runtime behavior monitoring → Falco (continuous monitoring, not point-in-time assessment)
- Node-level hardening on self-managed clusters → kube-bench

### Granular Active Check Selection

**Impact: MEDIUM — power user workflow**

`--active-checks privesc,network,dns,ports` for selecting which active recon categories to run. Extends the `--checks` pattern to active recon.

### Advanced Active Recon
- mTLS strict enforcement verification
- etcd probing from inside cluster
- `--recon-namespace` (deploy recon pod in a different namespace)

### Real-Time Notifications
- Webhook integration for Slack/Teams alerts on critical findings during scan
- Useful for long-running cluster-wide scans

### Project Rename
`kubectl-recon` doesn't reflect the full scope. Candidates: `operator-audit`, `opsec`, `opscan`.

---

## Contributing

Open an issue to discuss approach before submitting a PR. See [CONTRIBUTING.md](CONTRIBUTING.md).
