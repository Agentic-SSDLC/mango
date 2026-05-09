# kubectl-recon Usage Examples

## Namespace Scanning

```bash
# Default scan — all checks, AI analysis if API key set
oc recon -n production -o report --format all

# Offline — no AI, no API key needed
oc recon -n production --offline-only -o report --format all

# Verbose — detailed explanations with compliance references
oc recon -n production --offline-only --verbose -o report.md

# Specific checks only
oc recon -n production --checks pods,rbac --offline-only

# Skip slow checks
oc recon -n production --skip logs --offline-only

# Full cluster
oc recon -A --offline-only -o cluster-report --format all
```

## Operator Scanning

```bash
# List operators
oc recon --list-operators
oc recon --list-operators -n openshift-monitoring

# Scan an operator — discovers namespaces, maps RBAC, scans everything
oc recon --operator cluster-monitoring-operator --offline-only -o report --format all

# Operator recon — attack surface across all operator namespaces
oc recon --operator cluster-monitoring-operator --target-brief -o recon.md
```

## Active Recon

```bash
# Preview what would happen
oc recon -n production --active-recon --dry-run

# Deploy ephemeral pod and run probes
oc recon -n production --active-recon --offline-only

# Custom recon image
oc recon -n production --active-recon --recon-image nicolaka/netshoot:latest

# Full port scan (all 65535 ports — slow but thorough)
oc recon -n production --active-recon --port-scan full

# Skip port scanning
oc recon -n production --active-recon --port-scan none

# With operator — probes across all operator namespaces
oc recon --operator cluster-monitoring-operator --active-recon --offline-only
```

## Verification & Attack Paths

```bash
# Verify findings — tags as CONFIRMED or POTENTIAL
oc recon -n production --offline-only --verify --format json -o report.json

# Attack path analysis — chains findings into exploitation sequences
oc recon -n production --offline-only --attack-paths --format json -o report.json

# Both together
oc recon -n production --offline-only --verify --attack-paths --format all -o report
```

## Penetration Testing

```bash
# Recon report with testing commands and attack guidance
oc recon -n production --target-brief -o recon.md

# Cluster-wide recon
oc recon -A --target-brief -o recon.txt

# Full pentest workflow
oc recon --operator target-operator --offline-only --verify --attack-paths --active-recon --format all -o pentest

# Demonstrate operator exploitation (dry-run preview)
oc recon --operator target-operator --prove-exploit --offline-only -o exploit-report --format all

# Live exploit demonstration (creates and cleans up test CRs)
oc recon --operator target-operator --prove-exploit --no-dry-run --offline-only -o exploit-report --format all

# Test persistence mechanisms (can the attacker stay?)
oc recon --operator target-operator --test-persistence --offline-only -o persist-report --format all

# Compare against a previous scan (what got fixed?)
oc recon -n production --offline-only --baseline previous-scan.json -o delta-report --format all

# Quick recon — just show me the attack surface (seconds, not minutes)
oc recon --operator target-operator --quick

# Full passive assessment — everything except active/exploit testing
oc recon --operator target-operator --full -o report

# Exploitation testing — prove it's exploitable and persistent
oc recon --operator target-operator --exploit --offline-only -o exploit-report --format all

# Full autonomous pentest workflow (scan + verify + exploit + persistence + report)
oc recon --operator target-operator --auto-engage -o engagement --format all
```

## Multi-Session Engagements

```bash
# Day 1: Initial scan on dev cluster — save engagement state
oc recon --operator target-operator --save-engagement --offline-only --verify --attack-paths -o report --format all

# Day 1 continued: Active recon, results merged into same engagement
oc recon --operator target-operator --save-engagement --resume --active-recon --offline-only -o report --format all

# Day 2: Different cluster (staging) — engagement tracks the cluster change
oc recon --operator target-operator --save-engagement --resume --offline-only --verify -o report --format all

# Check engagement state
cat .recon-engagement/state.json | jq '.metadata, .clusters'

# Custom engagement directory (per-client, per-project)
oc recon -n production --save-engagement --engagement-dir ./engagements/client-acme --offline-only -o report --format all
```

If the cluster dies or you Ctrl-C mid-scan, engagement state is auto-saved. Resume with `--resume` to pick up from where you left off.

## Engagement Notes

```bash
# Add pre-engagement context from engineering
oc recon --operator target-operator --save-engagement --note "Engineering confirmed vuln-operator-sa cluster-admin is expected for migration"

# Add scope clarification
oc recon -n production --save-engagement --note "Only testing vuln-operator, not cluster-monitoring"

# Add accepted risk during assessment
oc recon --operator target-operator --save-engagement --resume --note "K8S-SEC-031 accepted risk per JIRA-1234"
```

Notes are persisted in the engagement state and rendered in the investigation trail.

## Multi-Tenancy Isolation

```bash
# Passive checks — auto-discover tenants, test isolation between them
oc recon -A --tenant-isolation --offline-only

# Passive checks — test specific namespaces
oc recon -n target-ns --tenant-isolation --tenant-namespaces team-alpha,team-beta --offline-only

# Simulated attacker tenant — prove isolation from inside a neighbor namespace
oc recon --tenant-test --tenant-ns team-alpha -n team-beta --offline-only

# Create temporary attacker namespace (auto-cleaned up)
oc recon --tenant-test -n team-beta --offline-only

# Dry-run
oc recon --tenant-test -n team-beta --dry-run
```

## External Surface Intelligence

```bash
# Namespace-scoped — Routes, Ingresses, NodePorts in scope
oc recon -n production --external-surface --offline-only

# Cluster-wide — all exposure + API server, console, OAuth, registry
oc recon -A --external-surface --offline-only

# Pipe to external tools
oc recon -A --external-surface --offline-only | grep "nmap"
```

## Output Filtering

```bash
# Show only CRITICAL findings in console (doesn't affect file output)
oc recon --operator target-operator --offline-only --min-severity CRITICAL

# Show CRITICAL and IMPORTANT only
oc recon -n production --offline-only --min-severity IMPORTANT
```

## CI/CD Integration

```bash
# Pipeline gate — exit code 2 on CRITICAL findings
oc recon -n staging --offline-only --fail-on CRITICAL

# SARIF for GitHub/GitLab/Azure DevOps
oc recon -n staging --offline-only --format sarif -o results.sarif

# All formats at once
oc recon -n staging --offline-only --format all -o scan-$(date +%Y%m%d)

# JSON for scripting
oc recon -n staging --offline-only --format json | jq '.summary'
```

## Custom Log Patterns

```bash
# Create patterns file
cat > patterns.txt << 'EOF'
GITHUB_TOKEN.*[a-zA-Z0-9]{40}
DATABASE_URL.*postgresql://.*
STRIPE_KEY.*sk_live_[a-zA-Z0-9]+
EOF

# Scan with custom patterns
oc recon -n production --checks logs --log-patterns patterns.txt --offline-only
```

## Large Cluster Optimization

```bash
# Smart defaults handle most cases automatically
oc recon -A --offline-only -o report --format all

# Manual tuning for very large clusters
oc recon -A --offline-only --namespace-batch --parallel-workers 20 --max-pods 100
```

## Claude Code (MCP)

```bash
# Register the MCP server
claude mcp add kubectl-recon -- python /path/to/mcp_server.py

# Then in Claude Code, ask:
# "Analyze the security of openshift-monitoring"
# "Scan the cluster-monitoring-operator"
# "Run active recon on kube-system"
# "Verify the critical findings"
```

Claude's workflow: `analyze()` → review findings → `verify()` high-risk ones → `active_recon()` if needed → `scan_tenant_isolation()` on shared clusters → produce report with CONFIRMED/POTENTIAL tags, attack paths, and exploitability context.
