# kubectl-recon Documentation

OpenShift/Kubernetes security scanner for pentesters, security auditors, and DevSecOps teams.

## Guides

- [Usage Examples](USAGE_EXAMPLES.md) — common workflows and command patterns
- [Pod Security Scan](POD_SECURITY_SCAN.md) — 40+ pod security checks reference
- [Operator Scanning](OPERATOR_SCANNING.md) — scan operators across all their namespaces
- [Active Recon](ACTIVE_RECON.md) — deploy ephemeral pod for internal probing
- [Agentic Testing](AGENTIC_TESTING.md) — verification, attack paths, engagement state, iterative MCP workflows
- [Framework Coverage](FRAMEWORK_COVERAGE.md) — OWASP K8s Top 10, MITRE ATT&CK, NSA/CISA, CIS coverage mapping
- [Compliance Standards](COMPLIANCE_STANDARDS.md) — PCI DSS 4.0, HIPAA, SOC 2 compatibility for auditors
- [Target Brief](TARGET_BRIEF.md) — pentesting reconnaissance report
- [SARIF Output](SARIF_OUTPUT.md) — CI/CD integration with GitHub, GitLab, Azure DevOps
- [Performance Optimization](PERFORMANCE_OPTIMIZATION.md) — tuning for large cluster scans

## Quick Reference

```bash
oc recon -n production -o report --format all       # scan namespace
oc recon --operator cluster-monitoring-operator      # scan operator
oc recon -n production --active-recon                # active recon
oc recon -n production --verify --attack-paths       # agentic analysis
oc recon -n production --save-engagement --resume    # multi-session engagement
oc recon --operator NAME --test-persistence          # persistence testing
oc recon --operator NAME --quick                     # fast attack surface recon
oc recon --operator NAME --full -o report            # full passive assessment
oc recon --operator NAME --exploit                   # exploitation testing
oc recon --operator NAME --auto-engage               # full autonomous pentest
oc recon -n production --target-brief -o recon.md           # pentest recon
oc recon -n production --fail-on CRITICAL            # pipeline gate
oc recon -n production --format json | jq .summary   # JSON to stdout
```
