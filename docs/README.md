<p align="center">
  <img src="../logo_by_gemini.png" alt="mango — OpenShift Penetration Testing Tool" width="500">
</p>

# mango Documentation

**AI-powered penetration testing for OpenShift/Kubernetes operators.**

mango is the only Kubernetes security tool built specifically for pentesters. It doesn't just find misconfigurations — it maps operator blast radius, proves exploitation chains with evidence, tests multi-tenancy isolation from a real attacker's perspective, and produces PTES-aligned reports with compliance mappings across 7 frameworks.

## What Makes This Different

- **Operator-native pentesting** — understands CRDs, webhooks, reconciliation loops, and operator RBAC graphs. Finds attack paths that generic scanners miss.
- **Evidence-backed exploitation** — doesn't just say "this is misconfigured." Proves it by creating test CRs, observing operator reconciliation, and capturing evidence.
- **Multi-tenancy breaking** — deploys a simulated attacker tenant pod and proves whether namespace isolation actually holds.
- **Exploitability context** — every finding tells you which attacker profile can exploit it (external, malicious tenant, compromised pod, insider) and what prerequisites are needed.
- **Agentic pentesting with Claude** — iterative scan-verify-exploit workflow via MCP. Claude decides what to probe next based on what it finds.
- **PTES-aligned reports** — scope, methodology, findings, evidence, remediation. Ready for client delivery.

## Guides

### Scanning

- [Pod Security Scanning](POD_SECURITY_SCAN.md) — 40+ container hardening checks across privileged access, host namespaces, capabilities, SUID, secrets, images, and more
- [Operator Scanning](OPERATOR_SCANNING.md) — discover operator blast radius, map RBAC graphs, analyze CRDs for exploitable fields, test webhooks, prove exploitation chains
- [Active Reconnaissance](ACTIVE_RECON.md) — deploy an ephemeral pod to probe from inside the cluster: metadata service, kubelet API, cross-namespace access, port scanning, container escape vectors
- [Control Plane Scanning](CONTROL_PLANE.md) — audit logging, ingress controller TLS, proxy config, node isolation, and 7 managed service attack scenarios (OAuth injection, MachineConfig tampering, alert suppression)
- [Tenant Isolation Testing](TENANT_ISOLATION.md) — SA isolation matrix, webhook scope, resource quotas, network isolation, and simulated attacker tenant proving real cross-tenant access
- [External Surface Intelligence](EXTERNAL_SURFACE.md) — Routes, Ingresses, NodePorts, LoadBalancers, cluster endpoints, technology-specific unauthenticated paths, tool-ready output for Nuclei/nmap/Burp

### Analysis

- [Agentic Testing with Claude](AGENTIC_TESTING.md) — 20 MCP tools, iterative verification, attack path chaining, evidence trail, engagement state management
- [Exploitability Metadata](EXPLOITABILITY.md) — attacker perspectives (external, tenant, low-privilege user, compromised pod, insider), prerequisites, and pentester notes for every finding
- [Target Brief](TARGET_BRIEF.md) — pentesting reconnaissance report with ready-to-run testing commands

### Compliance & Reporting

- [Compliance Standards](COMPLIANCE_STANDARDS.md) — PCI DSS 4.0 Req 11.4 pentest/segmentation, HIPAA Security Rule, SOC 2 TSC compatibility
- [Framework Coverage](FRAMEWORK_COVERAGE.md) — OWASP K8s Top 10, MITRE ATT&CK for Containers, NSA/CISA, CIS Benchmark coverage mapping
- [SARIF Output](SARIF_OUTPUT.md) — CI/CD integration with GitHub Advanced Security, GitLab SAST, Azure DevOps

### Pentest Methodology

- [OpenShift Penetration Testing Guide](OPENSHIFT_PENTEST_GUIDE.md) — comprehensive methodology from namespace-level to full cluster, PTES-aligned phases, OpenShift-specific attack vectors, network segmentation testing, PCI DSS schedule, complementary tools
- [ROSA Penetration Testing Guide](ROSA_PENTEST_GUIDE.md) — ROSA Classic and HCP specifics: AWS shared responsibility, IMDS, STS role trust, VPC segmentation, Red Hat support case process
- [ARO Penetration Testing Guide](ARO_PENTEST_GUIDE.md) — Azure-specific: Entra ID, managed identities, NSGs, Key Vault, confidential containers, Microsoft pen testing rules

### Operations

- [Usage Examples](USAGE_EXAMPLES.md) — common workflows, multi-session engagements, CI/CD pipelines, custom patterns
- [Performance Optimization](PERFORMANCE_OPTIMIZATION.md) — smart defaults, namespace batching, parallel workers for large clusters
- [Testing Strategy](TESTING.md) — test pyramid, mock cluster, adding tests for new features

## Quick Start

```bash
# Scan a namespace
oc mango -n production --offline-only -o report --format all

# Scan an operator — blast radius across all namespaces
oc mango --operator cluster-monitoring-operator --offline-only -o report --format all

# Full assessment — verify + attack paths + active recon + tenant isolation
oc mango --operator target-operator --full -o report

# Full autonomous pentest — everything + exploitation + persistence testing
oc mango --operator target-operator --auto-engage

# Test multi-tenancy isolation
oc mango -n target-ns --tenant-isolation --offline-only
oc mango --tenant-test --tenant-ns attacker-ns -n target-ns --offline-only

# External surface for targeted testing
oc mango -A --external-surface --offline-only

# Pipeline gate
oc mango -n staging --fail-on CRITICAL --format sarif -o scan.sarif

# Claude Code (MCP)
claude mcp add mango -- python /path/to/mcp_server.py
# "Analyze the security of openshift-monitoring"
# "Scan the cluster-monitoring-operator and prove exploitation"
```

## Stats

- **87 SARIF rules** (K8S-SEC-001 through K8S-SEC-094) with compliance mappings
- **7 compliance frameworks**: NIST 800-53, FedRAMP, CIS Kubernetes, NSA/CISA, PCI DSS 4.0, HIPAA, SOC 2
- **20 MCP tools** for agentic workflows with Claude
- **576+ tests** across 35 test files
- Severity levels aligned to [Red Hat classification](https://access.redhat.com/security/updates/classification): Critical, Important, Moderate, Low
