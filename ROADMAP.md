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

### Neon Integration (SAST++ Results Correlation) — TOP PRIORITY

**Impact: CRITICAL — complete application + infrastructure pentest picture**

Ingest results from Neon (SAST++ tooling) and correlate with mango's infrastructure findings for a unified pentest report. Neon provides application-level code analysis that mango can't do — vulnerable code paths, injection points, hardcoded secrets in source, insecure deserialization patterns. Combined with mango's infrastructure context, this enables attack chains that span from source code vulnerability to cluster compromise.

Requires detailed planning when Neon's output format and API are better understood. Key design questions:
- Neon output format (SARIF, JSON, custom?) and how to ingest it
- Correlation logic: map Neon findings to mango's discovered services, pods, and operators
- Attack chain construction: "Neon found SQL injection in this service → mango shows that service runs as SA with cluster-admin → full compromise"
- Unified report structure: where do Neon findings appear relative to infrastructure findings?
- Deduplication: Neon may find secrets in code that mango finds at runtime — need consistent handling

### Application-Layer Testing Integration

**Impact: HIGH — closes the infrastructure-to-application testing gap**

Automatically feed discovered external endpoints into application security scanners and merge results back into the mango report. Currently the handoff from `--external-surface` to external tools is manual — copy hostnames, run tools separately, combine findings by hand.

Target integrations:
- **Burp Suite** (priority) — three integration modes:
  - *Feed Burp*: generate Burp project config or sitemap with discovered URLs, auth context, and scope restrictions. Pentester opens in Burp with attack surface pre-mapped.
  - *Trigger Burp*: launch scans via Burp REST API (`/scan` endpoint) against discovered endpoints from a running Burp instance. Poll results via `/scan/{task_id}`.
  - *Enrich Burp findings* (novel): import Burp XML/HTML report and correlate web findings with mango's infrastructure context. "XSS on this Route → backed by SA with create pods/exec → pod compromise → operator SA token theft → cluster-admin." The attack chain from web vuln to cluster compromise. Nobody else does this correlation.
- **Nuclei** — open source, scriptable, K8s-specific templates for Prometheus/Grafana/ArgoCD/Kibana unauthenticated paths. Can run inside the recon pod for internal service testing.
- **ZAP** — OWASP web application scanner, API scanning, authenticated crawling
- **Nessus** — authenticated infrastructure scanning via REST API, TLS/SSL audit, CVE detection in running services, PCI ASV compliance scans

This is a significant scope expansion that requires careful planning:
- Scope control: only test endpoints explicitly authorized, never auto-scan without confirmation
- Result merging: map external tool findings back to mango's SARIF format with compliance mappings
- Credential handling: authenticated scanning requires secure credential passing
- Rate limiting: don't DoS the target during a pentest
- Report integration: application findings alongside infrastructure findings in one deliverable
- Liability: clear distinction between passive discovery and active application testing
- Licensing: Nuclei is open source; Burp and Nessus require licenses

Requires thorough planning before implementation — this touches scope, authorization, and could cause production impact if mishandled.

### System / Red Hat Operator Assessment Mode

**Impact: HIGH — meaningful reports for internal Red Hat testing**

When testing Red Hat system operators (cluster-monitoring-operator, ingress-operator, dns-operator, etc.), the assessment strategy differs from third-party operators. Findings like "operator has cluster-admin" are expected, not misconfigurations. Reports need to reflect this context or they produce noise that undermines credibility.

Requires careful planning:
- **Operator classification**: detect system operators via `openshift-*` namespace prefix, `ClusterOperator` resource presence, or Red Hat image registry. Tag findings accordingly.
- **Adjusted severity**: "SA has cluster-admin" on `cluster-monitoring-operator` is informational context, not a CRITICAL finding. Shift focus to SA token exposure, pod accessibility, and whether the broad permissions are reachable by an attacker.
- **Attack narrative shift**: for system operators, the primary question is "can an attacker steal this SA token and leverage its permissions?" not "are these permissions excessive?" Reports should emphasize the access path (pod compromise → token theft → managed service attacks) over the permissions themselves.
- **ClusterOperator integration**: discover system operators via `ClusterOperator` resources and `relatedObjects` (not just OLM CSV). Maps all namespaces, CRDs, and configurations the operator manages.
- **Red Hat-specific context**: note which findings are expected for the operator's role, which represent real risk, and which are defense-in-depth recommendations. Pentester and auditor audiences need different framing.
- **Managed platform awareness**: on ROSA/ARO, system operator namespaces are partially Red Hat SRE-managed. Flag what the customer can vs cannot remediate.
- **Least-privilege analysis**: prove whether cluster-admin is actually needed. Two approaches:
  - *Audit log analysis*: if API server audit logging is enabled, compare actual API calls the operator SA makes against granted permissions. If the SA has `*` on `*` but only reads configmaps and pods in 3 namespaces, recommend scoping down.
  - *Static RBAC analysis*: compare ClusterRole rules against the operator's `relatedObjects`, owned CRDs, and managed resources. Flag permissions that grant access to resources the operator doesn't own or manage.
  - *Minimal role generation*: produce a concrete least-privilege Role/ClusterRole that covers the operator's actual scope — "here's what you have, here's what you need, here's the diff." Gives Red Hat engineering actionable output to tighten operator RBAC.
- **Privilege-aware NetworkPolicy recommendations**: correlate missing NetworkPolicies with SA privilege level. Missing NetworkPolicy on a namespace with cluster-admin SA is significantly worse than on a namespace with view-only SA — the report should elevate severity and explicitly call out "any compromised pod can reach this cluster-admin token."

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

### File Capabilities Scanning (getcap)

**Impact: MODERATE — container privesc coverage**

Currently we decode effective capabilities from `/proc/self/status` (CapEff bitmask). `getcap -r /` finds binaries with **file-level capabilities** set (e.g., `cap_net_raw+ep` on a binary), which is a separate privesc vector. A binary with `cap_setuid+ep` can escalate to root regardless of the container's effective capability set.

Source: ansible-openshift-initial-recon `get_pod_caps` role.

### who-can Analysis

**Impact: MODERATE — RBAC visibility from the other direction**

Currently we test "can SA X do Y?" via `auth can-i`. The reverse question — "who can do Y in namespace Z?" — requires `oc who-can`. This shows ALL subjects (users, groups, SAs) with a permission, not just the ones we're scanning. Useful for identifying unexpected access paths.

Key resources to check: `create pods`, `create pods/exec`, `get secrets`, `update configmaps`, `create namespaces`.

Source: ansible-openshift-initial-recon `who_can` role.

### Metrics Port Identification

**Impact: LOW — information disclosure**

After port scanning, probe each open port for `/metrics` endpoint. Prometheus metrics often expose internal application state, database connection counts, error rates, and sometimes credentials in metric labels. Currently we find open ports but don't classify what they serve.

Source: ansible-openshift-initial-recon `run_full_tcp_scan` role.

### ClusterOperator Discovery

**Impact: LOW — built-in operator coverage**

Currently we discover operators via OLM CSV. Built-in OpenShift operators (dns-operator, ingress-operator, etc.) are managed via ClusterOperator resources with `relatedObjects` that list their namespaces, CRDs, and configurations. Parsing these would extend coverage to platform operators without OLM subscriptions.

Source: ansible-openshift-initial-recon `inspect_co_crd` role.

### RBAC Boundary Testing via Test Users

**Impact: LOW — requires cluster modification**

Create HTPasswd test users with specific roles (view, edit, admin, cluster-admin, self-provisioner) and test what each can access. Proves RBAC boundaries by logging in as each role and running `auth can-i --list`. Requires modifying the cluster's OAuth configuration — destructive, should be under `--destructive` flag.

Source: ansible-openshift-initial-recon `create_basic_users` role.

### FlowSchema / API Priority Abuse

**Impact: LOW — niche, availability-only impact**

Check if SAs can create/modify FlowSchemas (`flowschemas.flowcontrol.apiserver.k8s.io`). A malicious FlowSchema can starve legitimate API requests by assigning platform-critical operations (controller reconciliation, kubelet heartbeats) to low-priority queues, or prioritize attacker API calls during high load. Impact is availability (API DoS), not confidentiality or integrity. Requires cluster-scoped permissions that typically imply significant existing access.

Source: ansible-openshift-initial-recon `inspect_co_crd` role inspects FlowSchemas via ClusterOperator relatedObjects.

### Enhanced nmap Service Detection

**Impact: LOW — nice-to-have for deeper port analysis**

Currently our recon pod nmap scan uses `-sT --open -T4` (TCP connect, fast). The ansible repo uses `-Pn -sC -sV -p- --traceroute` which adds service version detection (`-sV`) and default NSE scripts (`-sC`). This identifies specific service versions (e.g., "Apache httpd 2.4.57" vs just "open port 8080"), runs basic vulnerability checks via NSE scripts, and traces network paths. Trade-off is significantly slower scans. Could be an option on the existing `--port-scan` flag (e.g., `--port-scan detailed`).

Source: ansible-openshift-initial-recon `run_full_tcp_scan` role.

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
