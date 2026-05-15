# What Mango Needs to Test Your Operator

Quick reference for operator product teams on what's required for a mango security assessment.

## Minimum Requirements

1. **Operator deployment name** — the Deployment name in the cluster (e.g., `cluster-monitoring-operator`)
2. **Cluster access** — `oc`/`kubectl` authenticated to the cluster where the operator is running
3. **RBAC permissions** — cluster-admin is ideal for full coverage. Namespace-level permissions work but limit some checks. The tool gracefully degrades and reports what it couldn't access.

That's it. Mango discovers everything else automatically — RBAC graph, CRDs, webhooks, operand namespaces, supply chain, blast radius.

## What Mango Discovers Automatically

No pre-work needed from the product team for these:

- ServiceAccount and full RBAC graph (ClusterRoleBindings, RoleBindings, dangerous permissions)
- CRDs owned (via OLM CSV or label heuristics)
- Webhooks registered (ValidatingWebhook, MutatingWebhook)
- Operand namespaces (where CRs are deployed)
- RBAC drift (CSV declared vs actual permissions)
- Supply chain (catalog, channel, InstallPlan approval)
- Operator profile (purpose, data sensitivity, business impact)
- Blast radius scoring

## What Improves Coverage (Optional)

These are not required but produce better results:

| If you provide... | Mango can additionally... |
|-------------------|--------------------------|
| A running operand/CR instance | Test CRD exploitation — does creating a CR trigger privileged pod creation? |
| Access to the operator's namespace | Run active recon: container privesc checks, credential hunting, kernel CVE correlation |
| A second namespace as "attacker" | Run simulated attacker tenant test — prove isolation from a neighbor's perspective |
| Active recon approval | Deploy ephemeral pod for network probing: metadata service, kubelet, cross-namespace, TLS, port scanning |
| `--prove-exploit` approval | Safely demonstrate exploitation chains — creates test CRs, observes reconciliation, captures evidence, cleans up |
| GEMINI_API_KEY or Claude Code | AI-enhanced report with narrative analysis, attack scenarios, remediation YAML |

## What the Assessment Covers

| Area | Checks | Rules |
|------|--------|-------|
| Pod security | 40+ checks: privileged, hostNetwork, root, capabilities, secrets in env, images | K8S-SEC-001–009 |
| RBAC | Overpermissioned SAs, cluster-admin, wildcards, escalation, impersonation | K8S-SEC-030–033, 068 |
| Network | NetworkPolicy coverage, default-deny, cross-namespace access | K8S-SEC-011, 022, 024 |
| Operator exploitation | CRD schema abuse, SA chain tracing, config injection, secret injection | K8S-SEC-040–048 |
| Persistence | RBAC backdoors, webhook injection, subscription tampering, hostPath | K8S-SEC-056–059 |
| Container privesc | SUID (GTFOBins), capabilities, file capabilities, escape vectors, kernel CVEs | K8S-SEC-060–063, 095, 101 |
| Credential hunting | Cloud creds, SSH keys, app configs, shell history, Git repos, DB creds | K8S-SEC-102–107 |
| Control plane | Audit logging, managed service attacks (OAuth, MachineConfig, Alertmanager) | K8S-SEC-074–083 |
| Tenant isolation | SA isolation matrix, webhook scope, resource quotas, network isolation | K8S-SEC-084–094 |
| Service mesh | mTLS enforcement, authorization policies, sidecar injection | K8S-SEC-096–098 |
| OpenShift-specific | Run-level bypass, SCC analysis, OLM supply chain | K8S-SEC-099–100 |
| Compliance | NIST 800-53, FedRAMP, CIS, NSA/CISA, PCI DSS 4.0, HIPAA, SOC 2 | All rules mapped |

## Commands

```bash
# Quick scan — see what's there (seconds)
oc mango --operator YOUR-OPERATOR --quick

# Full assessment — verify + attack paths + active recon + tenant isolation
oc mango --operator YOUR-OPERATOR --full -o report

# Maximum coverage — everything including exploitation testing
oc mango --operator YOUR-OPERATOR --comprehensive

# With AI analysis (requires GEMINI_API_KEY or Claude Code MCP)
oc mango --operator YOUR-OPERATOR --auto-engage
```

## Output

- Markdown report with PTES structure, Mermaid diagrams, exploitability metadata
- JSON for programmatic consumption
- SARIF for CI/CD integration (GitHub/GitLab security dashboards)
- All three with `--format all`

## Timeline

- Quick scan: ~10 seconds
- Full assessment: ~2-3 minutes
- Comprehensive (with active recon + tenant test): ~5 minutes
- AI-enhanced report: +30-60 seconds for AI analysis

## Questions Product Teams Usually Ask

**Q: Will it break anything?**
A: Default mode is read-only (API queries + `auth can-i`). Active recon deploys an ephemeral pod that's auto-cleaned. `--prove-exploit` creates test CRs in dry-run mode by default. Nothing destructive without explicit `--no-dry-run`.

**Q: Do we need to deploy anything special?**
A: No. Just have the operator running normally. Mango discovers everything from the operator's deployment name.

**Q: What permissions does the tester need?**
A: cluster-admin gives full coverage. Namespace-level admin in the operator's namespace works but limits cross-namespace and cluster-wide checks.

**Q: Do we need to be on a specific OpenShift version?**
A: Works on OpenShift 4.x (any version) and vanilla Kubernetes. Automatically detects ROSA, ARO, and managed platforms.

**Q: What about sensitive data in the report?**
A: Credential values found during scanning are stored internally for further testing but NEVER appear in report output. Reports show location and type only (e.g., "AWS credentials found at ~/.aws/credentials").
