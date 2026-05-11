# mango Roadmap

## Vision

mango is an **AI-first agentic penetration testing tool** for OpenShift/Kubernetes operators. The AI agent doesn't just report findings — it investigates, tests hypotheses, proves exploitability, and produces deliverables indistinguishable from a senior pentester's work.

The tool exists at the intersection of three capabilities no other tool combines:

1. **Operator-specific TTPs** — understands how operators work (CRDs, reconciliation, RBAC graphs, webhooks) and how to abuse them.
2. **Agentic investigation loop** — the AI iterates: scan → hypothesize → test → adapt → report. Each iteration refines the assessment.
3. **Pentest-quality deliverables** — reports that name specific resources, demonstrate exploitation chains with evidence, cite compliance controls, and include remediation YAML.

## Current State (v1.5.0)

- **87 SARIF rules** (K8S-SEC-001 through K8S-SEC-094) with compliance mapping across 7 frameworks (NIST 800-53, FedRAMP, CIS, NSA/CISA, PCI DSS 4.0, HIPAA, SOC 2)
- **20 MCP tools** for Claude agentic workflows
- **14 attack path templates** including 6 operator-specific chains
- **26 active recon checks** (8 network + 15 privesc/runtime on target pods + 3 operator-specific)
- **Exploitability metadata** on every finding: 5 attacker perspectives, 9 prerequisite types, pentester notes
- **Severity aligned to Red Hat classification**: Critical, Important, Moderate, Low
- **Multi-tenancy isolation** with SA isolation matrix and simulated attacker tenant
- **PTES-aligned reports** with scope & methodology, executive summary, exploitability overview, compliance mapping
- **Safe exploit demonstration** with reconciliation tracing and behavior observation
- **Multi-session engagement state** with auto-save, multi-cluster tracking, finding evolution
- **Managed platform detection** (ROSA, ARO, AWS, Azure, GCP)
- **Workflow aliases** (`--quick`, `--full`, `--exploit`, `--auto-engage`)
- **576 tests**, ruff-enforced code quality

---

## What's Been Implemented

### Operator-Aware Scanning
`--operator` discovers deployment, SA, RBAC graph, CRDs, webhooks, operand namespaces, RBAC drift, supply chain, blast radius. Scans all discovered namespaces. Operator profiling infers purpose, data sensitivity, and business impact from CSV metadata, CRD schemas, image names, and environment variables.

### Operator Exploitation & Persistence
CRD schema analysis for exploitable fields (privileged, hostPath, image injection), exposed SA → operator chain tracing, config injection testing. `prove_exploit` creates test CRs, observes operator reconciliation, captures evidence. `test_persistence` checks RBAC backdoors, webhook injection, subscription tampering, hostPath persistence.

### Operator Behavior Observation
When `prove_exploit --no-dry-run` creates a test CR, captures the full reconciliation chain: operator log classification, pod security context extraction, webhook effectiveness testing, reconciliation narrative.

### Multi-Operator Attack Surface
`--scan-all-operators` discovers every operator, profiles RBAC/CRDs/namespaces, finds cross-operator risks: shared namespaces, cross-operator CRD manipulation, compound cluster-admin, overlapping webhooks.

### Active Reconnaissance
26 checks from inside the cluster across two phases: network probes (metadata, kubelet, cross-namespace, TLS, ports) from a recon pod, and privesc checks (SUID, capabilities, escape vectors, runtime sockets, credentials) exec'd into target pods.

### Managed Control Plane Attacks (K8S-SEC-074–083)
Control plane config checks (audit logging, ingress TLS, proxy, node isolation) plus 7 managed service attack scenarios tested via `auth can-i` (OAuth injection, MachineConfig tampering, alert suppression, image registry redirect).

### External Attack Surface Intelligence
`--external-surface` gathers Routes, Ingresses, NodePorts/LBs, cluster endpoints, technology-specific unauthenticated paths. Tool-ready output for Nuclei, nmap, Burp. Scope-aware.

### Multi-Tenancy Isolation (K8S-SEC-084–094)
`--tenant-isolation` runs 6 passive checks (SA isolation matrix, webhook scope, resource quotas, node scheduling, network isolation, cross-namespace references). `--tenant-test` deploys a simulated attacker tenant pod to prove isolation.

### Additional Security Checks (K8S-SEC-064–073)
CronJob persistence, image registry write, Build capability, audit log deletion, impersonation, unused secrets, encryption at rest, admission enforcement, OAuth config, legacy SA tokens.

### Compliance Frameworks
PCI DSS 4.0, HIPAA Security Rule, SOC 2 TSC mappings for 21 key rules. Inline refs and report compliance mapping section render all 7 frameworks.

### Exploitability Metadata
Every finding tagged with attacker perspectives (external, tenant, api_user, compromised_pod, insider), prerequisite (pod_compromise, sa_token_theft, etc.), exploit position, and pentester notes. Exploitability overview table in reports.

### Verification, Attack Paths & Engagement State
Findings tagged CONFIRMED/POTENTIAL via runtime probes. 14 attack path templates. Multi-session engagement state with auto-save, multi-cluster tracking, investigation trail, agent context replay.

---

## Roadmap

### Application-Layer Testing Integration

**Impact: HIGH — closes the infrastructure-to-application testing gap**

Automatically feed discovered external endpoints into application security scanners and merge results back into the mango report. Currently the handoff from `--external-surface` to external tools is manual — copy hostnames, run tools separately, combine findings by hand.

Target integrations:
- **Nuclei** (primary) — open source, scriptable, K8s-specific templates for Prometheus/Grafana/ArgoCD/Kibana unauthenticated paths
- **ZAP** — OWASP web application scanner, API scanning, authenticated crawling
- **Nessus** — authenticated infrastructure scanning via REST API, TLS/SSL audit, CVE detection in running services, PCI ASV compliance scans

This is a significant scope expansion that requires careful planning:
- Scope control: only test endpoints explicitly authorized, never auto-scan without confirmation
- Result merging: map external tool findings back to mango's SARIF format with compliance mappings
- Credential handling: authenticated scanning requires secure credential passing
- Rate limiting: don't DoS the target during a pentest
- Report integration: application findings alongside infrastructure findings in one deliverable
- Liability: clear distinction between passive discovery and active application testing
- Licensing: Nuclei is open source; Nessus requires a license and API key

Requires thorough planning before implementation — this touches scope, authorization, and could cause production impact if mishandled.

### HTML/PDF Report Output

**Impact: HIGH — client deliverable quality**

- `--format html` with CSS styling, collapsible sections, embedded Mermaid diagrams
- Optional PDF via weasyprint
- Print-friendly layout for client deliverables

### JIRA Integration

**Impact: HIGH — audit workflow**

- Comment progress and attach reports to existing JIRA issue
- `--jira-issue KEY-123` flag, configurable in `.mango.yaml`

### Finding Lifecycle

**Impact: MODERATE — repeat assessments**

- `.mango-ignore` for acknowledged findings with tracker refs and expiry
- `--fail-on` only triggers on new unacknowledged findings
- Finding deduplication across namespaces

### Vulnerability vs Weakness Classification

**Impact: MODERATE — report quality**

- Static default classification for clear-cut cases (privileged container = vulnerability, missing LimitRange = weakness)
- Context-dependent findings marked for AI model to classify with full findings context
- Executive summary: "X vulnerabilities, Y weaknesses"

### Granular Check Selection

**Impact: MODERATE — power user control**

- `--active-checks privesc,network,dns,ports` for active recon categories
- Config file profiles (`--profile segmentation`)
- `--recon-namespace` for dedicated recon pod namespace

### Destructive Testing Mode (Staging Only)

**Impact: MODERATE — proves vectors exploitable under load**

Optional `--destructive` flag for staging clusters with explicit permission:
- Resource exhaustion to prove ResourceQuota gaps
- Fork bomb for cgroup limit testing
- Network flood for NetworkPolicy enforcement under load
- Auto-cleanup, time-limited, confirmation prompt required

### Cloud Identity Integration

**Impact: MODERATE — requires cloud provider access**

- ROSA STS role trust policy analysis
- ARO managed identity scope
- OIDC provider trust relationship validation
- Requires AWS/Azure CLI access — implement when engagements provide it

---

## Lower Priority

- Image CVE scanning via Clair/Trivy (other tools cover this well)
- Packaging & distribution (PyPI, container, oc plugin registry)
- Interactive mode / REPL
- Real-time notifications (Slack/Teams webhook)
- Custom rules / policy engine

**Out of scope:** Runtime behavior monitoring → Falco (continuous, not point-in-time)

---

## Contributing

Open an issue to discuss approach before submitting a PR. See [CONTRIBUTING.md](CONTRIBUTING.md).
