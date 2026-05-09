# kubectl-recon Roadmap

## Vision

kubectl-recon is an **AI-first agentic penetration testing tool** for OpenShift/Kubernetes operators. The AI agent doesn't just report findings -- it investigates, tests hypotheses, proves exploitability, and produces deliverables indistinguishable from a senior pentester's work.

The tool exists at the intersection of three capabilities no other tool combines:

1. **Operator-specific TTPs** -- understands how operators work (CRDs, reconciliation, RBAC graphs, webhooks) and how to abuse them. Not generic K8s scanning -- operator-native pentesting.

2. **Agentic investigation loop** -- the AI doesn't receive a static scan dump. It iterates: scan -> hypothesize -> test -> adapt -> report. Each iteration refines the assessment based on what it discovers.

3. **Pentest-quality deliverables** -- reports that name specific resources, demonstrate exploitation chains with evidence, cite compliance controls, and include remediation YAML. Ready to hand to a client or auditor.

## Current State (v1.4.0)

- **76 SARIF rules** with compliance mapping (NIST 800-53, FedRAMP, CIS, NSA/CISA)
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
- **537 tests**, ruff-enforced code quality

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

## Roadmap: Pentester Priorities

### 1. Managed Control Plane Attacks — IMPLEMENTED

**K8S-SEC-074 through K8S-SEC-083 (10 new rules):**

**Control plane config (scan_control_plane):**
- API server audit logging detection (K8S-SEC-083)
- Ingress controller TLS profile and default certificate validation
- Proxy configuration analysis (noProxy wildcard, HTTP without HTTPS)
- Control plane node isolation: workloads on masters (K8S-SEC-081), master tolerations (K8S-SEC-082)

**Managed service attacks (scan_managed_service_attacks):**
- OAuth client injection (K8S-SEC-074)
- MachineConfig tampering (K8S-SEC-075)
- ClusterVersion manipulation (K8S-SEC-076)
- Alertmanager suppression (K8S-SEC-077)
- Ingress controller abuse (K8S-SEC-078)
- Image registry redirect (K8S-SEC-079)
- Monitoring injection (K8S-SEC-080)

### 2. External Attack Surface Intelligence — IMPLEMENTED

`--external-surface` flag (or automatic with `-A`) gathers external attack surface from inside the cluster:
- Routes, Ingresses, NodePort/LoadBalancer services with actual external IPs
- Cluster-wide endpoints: API server, console, OAuth server, image registry
- Technology-specific unauthenticated endpoint lists (Prometheus, Grafana, Alertmanager, Kibana, ArgoCD, Jenkins)
- Tool-ready output: hostname list (Nuclei/ffuf), nmap command, URL list (Burp)
- Scope-aware: namespace scope shows only in-scope exposure, cluster-wide with `-A` or `--external-surface`

### 3. Multi-Tenancy Isolation Assessment

**Impact: HIGH — critical for shared clusters**

Ref: [Insinuator Namespace-Based Multi-Tenancy Methodology](https://insinuator.net/2026/03/methodology-for-assessing-namespace-based-multi-tenancy-setups/)

New scan mode: `--tenant-isolation` (or `--multi-tenancy`) that systematically tests namespace isolation between tenants sharing a cluster.

**Tenant isolation matrix:**
- Given namespaces as tenants, test every SA in tenant A for access to tenant B's resources (secrets, configmaps, pods, exec)
- Not just "has cluster-admin" but "can `team-alpha/deployer-sa` read secrets in `team-beta`?"
- Output as an isolation matrix table showing what crosses boundaries

**Resource exhaustion / quota analysis:**
- ResourceQuota configured per tenant namespace?
- LimitRange defaults set?
- Can one tenant consume shared resources (CPU, memory, storage) starving others?

**Cross-namespace CRD references:**
- Can CRs in tenant A reference Secrets/ConfigMaps/Services in tenant B?
- Ingress backends, cert-manager issuers, service mesh configs that cross namespace boundaries
- Annotation-based cross-tenant interference (Ingress NGINX annotations, storage class annotations)

**Webhook tenant scope:**
- Do mutating/validating webhooks apply cluster-wide or only to the owning namespace?
- Can a webhook installed by tenant A mutate pods in tenant B?

**Node scheduling isolation:**
- Are tenants constrained to specific node pools via nodeSelector/affinity?
- Can tenant A's pods schedule on the same nodes as tenant B's?
- Taint/toleration analysis per tenant namespace

**Data-plane network isolation:**
- Active probing between tenant namespaces (extend current cross-namespace check)
- Service mesh policy enforcement between tenants
- Egress restrictions per tenant

**Simulated attacker tenant (`--tenant-test`):**
- Deploy a recon pod in a separate namespace as a simulated malicious tenant
- Use default SA (or minimal SA) — represents what a real neighbor tenant can do
- From inside that pod: test API access to target namespace (secrets, pods, configmaps, exec)
- Test network reach to target services, DNS resolution, service discovery
- Proves isolation (or lack thereof) from an actual tenant perspective, not just RBAC theory
- Clean up namespace after test
- `--tenant-ns NAME` to use an existing namespace instead of creating one

### 4. Additional Security Checks — IMPLEMENTED

**K8S-SEC-064 through K8S-SEC-073 (10 new rules):**
- CronJob creation permissions (T1053.007 — scheduled persistence)
- Image registry write access (T1525 — supply chain)
- Build capability (T1612 — OpenShift Builds)
- Audit log deletion permissions (T1070 — cover tracks)
- Impersonation permissions (CIS 5.1.8)
- Unused/orphaned secrets not referenced by any pod
- Secret encryption at rest validation
- Admission controller enforcement (PSA warn-only vs enforce)
- OAuth configuration audit (HTPasswd, mappingMethod, token lifetime)
- Legacy long-lived SA tokens (non-expiring secret-based tokens)

### 5. HTML/PDF Report Output

**Impact: HIGH — client deliverable quality**

- `--format html` with CSS styling, collapsible sections, embedded Mermaid diagrams
- Optional PDF via weasyprint
- Print-friendly layout for client deliverables

### 6. Additional Compliance Frameworks — IMPLEMENTED

**Impact: HIGH — required for audit deliverables**

PCI DSS 4.0, HIPAA Security Rule, and SOC 2 TSC control mappings added to `COMPLIANCE_MAP` for 21 key SARIF rules. Inline compliance refs and report compliance mapping section render all 7 frameworks. Compliance standards compatibility document covers PCI DSS Req 11.4 (pentest/segmentation), HIPAA 164.312 safeguards, and SOC 2 CC4/CC6/CC7 criteria.

### 7. JIRA Integration

**Impact: HIGH — required for audit workflow**

- Comment progress and attach reports to existing JIRA issue
- `--jira-issue KEY-123` flag, configurable in `.kubectl-recon.yaml`

### 8. Finding Lifecycle

**Impact: MEDIUM — repeat assessments**

- `.recon-ignore` for acknowledged findings with tracker refs and expiry
- `--fail-on` only triggers on new unacknowledged findings
- Finding deduplication across namespaces

### 9. Granular Check Selection

**Impact: MEDIUM — power user control**

- `--active-checks privesc,network,dns,ports` for active recon categories
- Config file profiles (`--profile segmentation`)
- Advanced active recon: mTLS enforcement, etcd probing, `--recon-namespace`

### 10. Destructive Testing Mode (Staging Only)

**Impact: MEDIUM — proves vectors exploitable, not just present**

Optional `--destructive` flag for staging clusters with explicit permission. Disabled by default, requires confirmation prompt.

**Safe demonstrations (current):**
- Demonstrate `ss` vs declared containerPorts, capability decode vs pod spec
- Writable path file creation test (create + delete)

**Destructive tests (new, staging only):**
- Resource exhaustion / DoS: deploy pods that consume all available CPU/memory to prove ResourceQuota gaps
- Fork bomb in container to test cgroup limits
- CRD creation flood to test rate limiting
- Large ConfigMap/Secret creation to test etcd size limits
- Network flood between namespaces to test NetworkPolicy enforcement under load

Must include: confirmation prompt, auto-cleanup, time-limited execution, and clear warnings in the report that these tests were performed.

---

## Lower Priority

### Cloud Identity Integration

**Impact: MEDIUM — requires cloud provider access not always available in pentests**

- ROSA STS role trust policy analysis (is trust too broad? any SA can assume cloud role?)
- ARO managed identity scope (overly permissive?)
- OIDC provider trust relationship validation
- Requires AWS CLI / Azure CLI access or SA annotation parsing — not always provided during engagements. Implement when a pentest provides the access to test against.

- Image CVE scanning via Clair/Trivy (other tools cover this, but useful for point-in-time snapshot with dynamic kernel CVE correlation via OSV.dev)
- Packaging & distribution (PyPI, container, oc plugin registry)
- Interactive mode / REPL
- Real-time notifications (Slack/Teams webhook)
- Custom rules / policy engine
- Project rename

**Out of scope:** Runtime behavior monitoring → Falco (continuous, not point-in-time)

---

## Contributing

Open an issue to discuss approach before submitting a PR. See [CONTRIBUTING.md](CONTRIBUTING.md).
