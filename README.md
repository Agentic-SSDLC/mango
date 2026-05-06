# kubectl-recon

Lightning-fast Kubernetes and OpenShift security scanner for pentesters, security auditors, and DevSecOps teams.

> **📢 Project Renamed:** This project was previously called `kubectl-gemini`. See [MIGRATION.md](MIGRATION.md) for upgrade instructions.

## Features

- 🤖 **AI-Powered Analysis**: Claude (via MCP plugin) or Gemini (via API) provide intelligent security insights with attack scenarios
- 🔍 **Comprehensive Scanning**: Analyzes RBAC, network policies, secrets, pod security, and more
- 🚀 **Offline Mode**: Run pod and log scans locally without AI (no API key needed)
- 🔒 **Pod Security Scanner**: Checks for 40+ security misconfigurations and vulnerabilities
- 📝 **Log Analysis**: Scans pod logs for exposed secrets, keys, and credentials
- ⚡ **Event Monitoring**: Analyzes cluster warning events
- 🎯 **Permission-Aware**: Works with namespace-level or cluster-admin permissions
- 📊 **Batch Processing**: Handles large clusters with parallel processing
- 💾 **Report Generation**: Save detailed Markdown reports
- 🔧 **SARIF Output**: Native CI/CD integration (GitHub, GitLab, Azure DevOps)
- 🔌 **Claude Code Plugin**: MCP server lets Claude analyze scan data directly — no Gemini API key needed

## TL;DR - Quick Commands

```bash
# 🌟 RECOMMENDED: Single namespace comprehensive audit
kubectl recon -n production --comprehensive -o full-audit.md

# ⚡ EASIEST: Full cluster scan with smart defaults
# Automatically optimizes based on cluster size!
kubectl recon -A -o cluster-scan.md

# Basic resource analysis only (RBAC, NetworkPolicies, no pod security)
kubectl recon -n production -o resources-audit.md

# Pod security with AI (faster, focused)
kubectl recon -n production --pods-only -o pod-audit.md

# Offline scan (free, no API key)
kubectl recon -n production --comprehensive --offline-only --verbose

# CI/CD: SARIF output for GitHub/GitLab/Azure DevOps
kubectl recon -n production --comprehensive --offline-only --format sarif -o results.sarif

# All outputs in one run (markdown + SARIF + JSON, nmap -oA style)
kubectl recon -n production --comprehensive --offline-only --format all -o results

# CI/CD pipeline gate (exit 2 on CRITICAL findings)
kubectl recon -n production --comprehensive --offline-only --fail-on CRITICAL -o report.md

# Operator-scoped scan (across all namespaces the operator touches)
kubectl recon --operator cert-manager -o operator-audit.md

# List available operators
kubectl recon --list-operators

# Penetration testing recon
kubectl recon -n production --recon -o recon.txt
```

**🎯 Smart Defaults:** When you use `-A` (full cluster scan), the tool automatically:
- Detects your cluster size
- Enables `--comprehensive` (pod + log scanning) for comprehensive coverage
- Enables `--offline-only` for clusters with 100+ pods (AI doesn't scale)
- Enables `--namespace-batch` for clusters with 200+ pods (5-10x faster)
- Tunes `--parallel-workers` based on cluster size

**Just run `kubectl recon -A` and get optimal performance automatically!**

[What gets analyzed in each mode? →](docs/WHAT_GETS_ANALYZED.md)
[How to optimize large cluster scans? →](docs/PERFORMANCE_OPTIMIZATION.md)

## Quick Start

### Installation

```bash
# Clone or download kubectl-recon.py
curl -O https://raw.githubusercontent.com/yourrepo/kubectl-recon.py
chmod +x kubectl-recon.py

# Optional: Install as kubectl plugin
sudo mv kubectl-recon.py /usr/local/bin/kubectl-recon
# or
mkdir -p ~/.kube/plugins
mv kubectl-recon.py ~/.kube/plugins/kubectl-recon
```

### Requirements

- Python 3.7+
- `kubectl` or `oc` CLI configured and authenticated
- (Optional) PyYAML for YAML config support: `pip install pyyaml`
- (For AI analysis) Gemini API key from [Google AI Studio](https://makersuite.google.com/app/apikey)

## Usage

### Operator Scanning (OpenShift / Kubernetes)

Scan an operator by name instead of namespace. The tool discovers every namespace the operator touches and scans across all of them:

```bash
# List available operators
kubectl recon --list-operators

# Scan an operator — discovers namespaces, maps RBAC, scans everything
kubectl recon --operator cluster-monitoring-operator --offline-only -o report --format all

# Operator recon — attack surface across all operator namespaces
kubectl recon --operator cluster-monitoring-operator --recon -o recon-report.md
```

**What `--operator` does:**

1. **Finds the operator** — locates the Deployment and ServiceAccount by name
2. **Maps RBAC** — traces ClusterRoleBindings and RoleBindings to identify all namespace access and dangerous permissions (secret access, RBAC manipulation, wildcards)
3. **Discovers CRDs** — finds Custom Resource Definitions the operator owns (via OLM CSV or label heuristics)
4. **Discovers webhooks** — identifies ValidatingWebhookConfigurations and MutatingWebhookConfigurations
5. **Finds operand namespaces** — queries each owned CRD to find namespaces with managed resources
6. **Detects RBAC drift** — compares CSV-declared permissions against actual ClusterRole rules (OpenShift/OLM)
7. **Assesses supply chain** — catalog source, update channel, InstallPlan approval mode
8. **Computes blast radius** — CRITICAL/HIGH/MEDIUM/LOW based on scope and permission severity
9. **Scans all discovered namespaces** — pod security, network policies, PSA labels, SCC usage, log secrets

**Example output (access map):**
```
OPERATOR ACCESS MAP
======================================================================
Operator:        cluster-monitoring-operator
Namespace:       openshift-monitoring
ServiceAccount:  cluster-monitoring-operator
Blast Radius:    CRITICAL

Namespace Access Map:
  [cluster-wide]                    -- ClusterRole with 105 rules
  openshift-monitoring              -- operator home, full access
  openshift-user-workload-monitoring -- manages operands

Dangerous Permissions (26):
  [CRITICAL] alertmanagers (*) - cluster-wide - Wildcard access
  [HIGH] clusterrolebindings (create, update, delete) - RBAC manipulation
  [HIGH] secrets (list, watch) - Cluster-wide secret read access

Webhooks (3):
  [Validating] prometheusrules.openshift.io
  [Validating] alertmanagerconfigs.openshift.io
```

Works on both OpenShift (with OLM/CSV metadata) and vanilla Kubernetes (falls back to Deployment + RBAC tracing).

### Pod Security with AI (Recommended) 🎯

Fast pod security analysis with AI-enhanced reporting, skipping full resource gathering:

```bash
# Pod security scan with AI analysis
kubectl recon -n my-namespace --pods-only

# Full cluster pod security audit
kubectl recon -A --pods-only -o pod-report.md

# With namespace-only permissions
kubectl recon -n my-namespace --pods-only --no-cluster-scope
```

**Perfect for:**
- Quick security assessments with AI insights
- Container security audits
- Weekly pod hardening reviews
- Faster than full audit, smarter than offline-only

**What you get:**
- ✅ All pod security checks (40+ issues)
- ✅ AI-powered attack scenario analysis
- ✅ Prioritized remediation with YAML examples
- ✅ Defense-in-depth recommendations
- ⚡ 3-5x faster than full cluster audit

[See example output →](docs/PODS_ONLY_EXAMPLE.md)

### Recon Mode (For Penetration Testers) 🎯

Generate comprehensive reconnaissance reports with attack guidance for penetration testing:

```bash
# Generate recon report
kubectl recon -n production --recon

# Cluster-wide recon
kubectl recon -A --recon -o recon-report.txt

# Operator-scoped recon (across all namespaces the operator touches)
kubectl recon --operator cert-manager --recon

# Works without API key
```

**Perfect for:**
- Penetration testing engagements
- Red team exercises
- Bug bounty reconnaissance
- Junior tester onboarding
- Attack surface mapping

**What you get:**
- 📡 External attack surface (LoadBalancers, Ingresses, NodePorts)
- 🔍 Internal resources (ServiceAccounts, Secrets, Technologies)
- 🛠️ Ready-to-use testing commands (nmap, gobuster, nuclei, etc.)
- 📋 Step-by-step penetration testing workflow
- 🎯 Kubernetes-specific attack techniques
- 📚 Tool recommendations and guidance

[See recon mode guide →](docs/RECON_MODE.md)

### Offline-Only Mode (No API Key Required) ⚡

Run fast, local security scans without sending data to AI:

```bash
# Pod security scan only
kubectl recon -n my-namespace --scan-pods --offline-only

# Enhanced with detailed explanations
kubectl recon -n my-namespace --scan-pods --offline-only --verbose

# Pod + log scans with report
kubectl recon -n my-namespace --scan-pods --scan-logs --offline-only -o report.md

# Full cluster offline scan
kubectl recon -A --scan-pods --offline-only --verbose
```

**Perfect for:**
- Daily security checks
- CI/CD pipelines
- Air-gapped environments
- Quick security validation
- No API costs

**New in verbose mode:**
- 📖 Detailed explanations for each finding
- 💥 Potential impact descriptions
- 🎯 Attack technique examples
- ✅ Quick remediation guidance
- 📋 Prioritized remediation checklist

**Output truncation:**
By default, offline/recon modes truncate long lists (20 findings per severity, 10 service accounts, etc.) for readability. Use `--full-output` to see everything without truncation.

[Why truncation happens & how to control it →](docs/OUTPUT_TRUNCATION.md)

### Full AI Analysis (Requires API Key) 🤖

Comprehensive security audit with AI-powered insights:

```bash
# Set API key
export GEMINI_API_KEY="your-api-key-here"

# 🌟 RECOMMENDED: Comprehensive audit with ALL scans enabled
kubectl recon -n my-namespace --comprehensive -o full-audit.md

# Same as above (--comprehensive enables both --scan-pods and --scan-logs)
kubectl recon -n my-namespace --scan-pods --scan-logs -o full-audit.md

# Basic audit (Kubernetes resources ONLY - no pod/log scanning)
kubectl recon -n my-namespace -o resources-only.md

# Full cluster audit with batching
kubectl recon -A --comprehensive --batch-size 50 -o cluster-audit.md

# With custom log patterns
kubectl recon -n my-namespace --comprehensive --log-patterns patterns.txt
```

**What each mode analyzes:**

| Command | Pod Security | Log Scanning | K8s Resources (RBAC, NetworkPolicies, etc.) |
|---------|--------------|--------------|---------------------------------------------|
| `kubectl recon -n ns` | ❌ No | ❌ No | ✅ Yes (RBAC, NetworkPolicies, Services, etc.) |
| `kubectl recon -n ns --scan-pods` | ✅ Yes | ❌ No | ✅ Yes |
| `kubectl recon -n ns --scan-logs` | ❌ No | ✅ Yes | ✅ Yes |
| `kubectl recon -n ns --comprehensive` ⭐ | ✅ Yes | ✅ Yes | ✅ Yes |

💡 **Important**: Without `--scan-pods` or `--scan-logs`, you get AI analysis of Kubernetes resources (RBAC, NetworkPolicies, Secrets, Services, etc.) but NOT detailed pod security checks or log scanning.

[Detailed breakdown of what gets analyzed →](WHAT_GETS_ANALYZED.md)

**Perfect for:**
- Weekly security reviews
- Compliance audits
- Detailed attack scenario analysis
- Remediation guidance
- Deep security insights

## Choosing the Right Mode

| Mode | Command | Speed | API Key | Use Case | Analysis Depth |
|------|---------|-------|---------|----------|----------------|
| **Pods-Only AI** | `--pods-only` | ⚡⚡ Fast | ✅ Required | Pod security audit with AI | Deep pod analysis |
| **Offline-Only** | `--offline-only --scan-pods` | ⚡⚡⚡ Fastest | ❌ Not needed | Quick checks, CI/CD | Raw findings only |
| **Full AI Audit** | `--scan-pods --scan-logs` | 🐢 Slow | ✅ Required | Comprehensive compliance | Complete cluster analysis |

**Quick Decision:**
- Need AI insights on pods? → Use `--pods-only` ⭐ **Recommended**
- No API key available? → Use `--offline-only`
- Full compliance audit? → Use full audit
- CI/CD pipeline? → Use `--offline-only`

[Detailed mode comparison →](docs/MODES_COMPARISON.md)

## What Gets Checked

### Offline Pod Security Scan (`--scan-pods`)

Checks 40+ security issues including:

- ✅ Privileged containers
- ✅ Host namespace access (network, PID, IPC)
- ✅ Running as root (UID 0)
- ✅ Privilege escalation
- ✅ Dangerous Linux capabilities
- ✅ Sensitive host path mounts
- ✅ Image security (:latest tags, digest pinning)
- ✅ Resource limits and requests
- ✅ Secrets in environment variables
- ✅ Service account configuration
- ✅ Security profiles (AppArmor, seccomp, SELinux)
- ✅ Liveness/readiness probes

[Full details →](docs/POD_SECURITY_SCAN.md)

### Offline Log Scan (`--scan-logs`)

Scans pod logs for sensitive patterns:

- 🔑 AWS Access Keys
- 🔑 Google API Keys
- 🔑 Private Key Headers
- 🔑 Passwords, Tokens, API Keys
- 🔑 Custom patterns (via `--log-patterns`)

### AI Analysis (Full Mode)

Additionally analyzes:

- 🎭 RBAC roles and bindings
- 🌐 Network policies
- 🔐 Secrets management
- 🌍 Service exposure (LoadBalancer, NodePort, Ingress, Routes)
- 🎨 Custom Resource Definitions (CRDs)
- 🔧 Webhook configurations
- 📋 Overall configuration hygiene
- 🎯 Attack scenarios and remediation

## Command-Line Options

```
usage: kubectl-recon.py [-h] [-n NAMESPACE] [-A] [--no-cluster-scope]
                         [--operator OPERATOR] [--list-operators]
                         [--comprehensive] [--scan-pods] [--scan-logs]
                         [--log-patterns FILE] [--log-tail N]
                         [--pods-only] [--offline-only] [--recon]
                         [--verbose] [--full-output]
                         [--format {markdown,json,sarif,all}]
                         [--batch-size N] [--concurrency N]
                         [--parallel-workers N] [--max-pods N]
                         [--namespace-batch]
                         [-o FILE] [--model MODEL] [--config FILE]
                         [--fail-on {CRITICAL,HIGH,MEDIUM,LOW}] [--version]

Options:
  -h, --help            Show help message
  -n, --namespace       Namespace to audit (default: default)
  -A, --all-namespaces  Audit all namespaces (requires cluster-admin)
  --no-cluster-scope    Skip cluster-scoped resources (for namespace-only permissions)

Operator Scanning:
  --operator OPERATOR   Scan across all namespaces the operator touches
  --list-operators      List available operators

Scan Options:
  --comprehensive       Enable ALL scans (--scan-pods + --scan-logs). Recommended! ⭐
  --scan-pods           Scan pod security configurations
  --scan-logs           Scan pod logs for sensitive patterns (secrets, keys, tokens)
  --log-patterns FILE   Custom regex patterns file for log scanning
  --log-tail N          Number of log lines to scan (default: 50)

Analysis Modes:
  (default)             AI analysis of Kubernetes resources (RBAC, NetworkPolicies, etc.)
  --pods-only           Analyze ONLY pods with AI (fast, skips resource gathering)
  --offline-only        Run scans without AI analysis (no API key needed)
  --recon               Generate penetration testing recon report (no API key needed)
  --verbose             Enhanced offline reporting with detailed explanations
  --full-output         Show complete output without truncation (offline/recon modes only)

AI Analysis:
  --model MODEL         Gemini model to use (default: gemini-2.5-pro)
  --batch-size N        Split into chunks of N resources (default: 0=disabled)
  --concurrency N       Concurrent batch workers (default: 3)

Performance Options (for large clusters):
  --namespace-batch     Process namespaces one at a time (recommended for -A scans)
  --parallel-workers N  Parallel workers for pod/log scanning (default: 10)
  --max-pods N          Limit pods scanned per namespace (0=unlimited, uses random sampling)

Output:
  -o, --output FILE     Save report to file
  --format FORMAT       Output format: markdown (default), json, sarif, or all
                        --format all -o basename produces basename.md, basename.sarif, basename.json (nmap -oA style)
                        --format json or --format sarif without -o goes to stdout
  --fail-on SEVERITY    Exit code 2 if findings at or above SEVERITY (CRITICAL/HIGH/MEDIUM/LOW)
  --config FILE         Config file path (default: ~/.kubectl-recon.yaml)
  --version             Show version and exit
```

## Configuration

Create `~/.kubectl-recon.yaml` (optional):

```yaml
api_key: "your-gemini-api-key"
model: "gemini-2.5-pro"
```

Or use environment variable:
```bash
export GEMINI_API_KEY="your-api-key"
```

## Examples

### 🌟 Comprehensive Security Audit (Recommended)
```bash
# Complete analysis with everything enabled
kubectl recon -n production --comprehensive -o full-audit.md

# Cluster-wide comprehensive audit
kubectl recon -A --comprehensive --batch-size 50 -o cluster-audit-$(date +%Y%m%d).md
```

### Basic Resource Analysis (Fast)
```bash
# Analyze ONLY Kubernetes resources (RBAC, NetworkPolicies, Secrets, etc.)
# Does NOT scan pod security configs or logs
kubectl recon -n production -o resources-audit.md
```

### Pod Security Audit
```bash
# AI-enhanced pod security analysis (faster than full audit)
kubectl recon -n production --pods-only -o pod-report.md

# Cluster-wide pod audit
kubectl recon -A --pods-only
```

### Penetration Testing Reconnaissance
```bash
# Generate recon report for pentest
kubectl recon -n production --recon -o recon.txt

# Cluster-wide attack surface mapping
kubectl recon -A --recon
```

### Daily Security Check
```bash
# Quick offline check before deploying (no API key)
kubectl recon -n production --comprehensive --offline-only --verbose

# Just pod security offline
kubectl recon -n production --scan-pods --offline-only

# Complete output for file (no truncation)
kubectl recon -n production --comprehensive --offline-only --verbose --full-output -o complete-scan.md
```

### CI/CD Integration
```bash
# Fast offline check in pipeline (no API cost)
kubectl recon -n staging --scan-pods --offline-only -o scan.txt
if grep -q "CRITICAL" scan.txt; then exit 1; fi

# SARIF output for GitHub/GitLab/Azure DevOps integration
kubectl recon -n staging --comprehensive --offline-only --format sarif -o results.sarif
```

[Complete SARIF/CI/CD integration guide →](docs/SARIF_OUTPUT.md)
[Ready-to-use CI/CD examples →](examples/)

### Claude Code Plugin (MCP Server)

When used in Claude Code, Claude provides the AI analysis — no Gemini API key needed. The MCP server (`mcp_server.py`) exposes 9 tools that return structured scan data, and Claude analyzes the findings, chains attack paths, and provides remediation guidance.

```bash
# Register with Claude Code
claude mcp add kubectl-recon -- python /path/to/mcp_server.py

# Or auto-discovered via .mcp.json when working in the project directory
```

**Two ways to use AI analysis:**
| Method | AI Provider | Setup | Best For |
|--------|------------|-------|----------|
| Claude Code + MCP | Claude | Just register the MCP server | Interactive analysis, agentic workflows |
| Standalone CLI | Gemini | Set `GEMINI_API_KEY` | CI/CD pipelines, batch reports |

Both paths use the same scanning engine. The MCP tools return structured JSON; the CLI can output markdown, SARIF, or JSON.

### Custom Log Patterns

Create `my-patterns.txt`:
```
# Custom regex patterns (one per line)
GITHUB_TOKEN.*[a-zA-Z0-9]{40}
DATABASE_URL.*postgresql://.*
STRIPE_KEY.*sk_live_[a-zA-Z0-9]+
```

Run:
```bash
kubectl recon -n prod --scan-logs --log-patterns my-patterns.txt --offline-only
```

[More examples →](docs/USAGE_EXAMPLES.md)

## Optimizing Full Cluster Scans (-A)

### ⚡ Easiest: Use Smart Defaults

**Just run this - it automatically optimizes based on your cluster size:**

```bash
kubectl recon -A -o cluster-scan.md
```

The tool will:
- 🔍 Detect your cluster size (pod count)
- 🤖 Auto-enable comprehensive scanning (`--comprehensive`)
- 🚀 Auto-enable offline mode for large clusters (100+ pods)
- ⚡ Auto-enable namespace batching for very large clusters (200+ pods)
- 🎯 Auto-tune parallel workers (10-20 based on cluster size)
- 📊 Show you what optimizations were applied

**Example output:**
```
🔍 Detected 347 pods in cluster
💡 Auto-enabling --comprehensive (pod+log scanning) for comprehensive cluster audit
💡 Auto-enabling --offline-only mode (cluster has 347 pods)
💡 Auto-enabling --namespace-batch mode for optimal performance (347 pods)
💡 Auto-tuning parallel workers to 15 (medium cluster)
```

### 🔧 Manual Optimization (Advanced)

If you want more control over the optimization:

#### Namespace-Batched Mode

Process one namespace at a time for better performance and progress tracking:

```bash
# Optimized full cluster scan (FASTEST for large clusters)
kubectl recon -A --comprehensive --offline-only --namespace-batch -o report.md

# With custom worker count
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 20

# Sample large namespaces (scan first 100 pods per namespace)
kubectl recon -A --comprehensive --offline-only --namespace-batch --max-pods 100
```

**Benefits:**
- ⚡ 5-10x faster than standard `-A` mode
- 📊 Real-time progress (shows current namespace)
- 💾 Lower memory usage (processes one namespace at a time)
- 🎯 Better for clusters with 50+ namespaces

### Performance Tuning

Control parallelization and sampling:

```bash
# Increase parallel workers (faster, more API load)
kubectl recon -A --comprehensive --offline-only --parallel-workers 20

# Sample pods for very large clusters (e.g., only scan 200 random pods total)
kubectl recon -A --scan-pods --offline-only --max-pods 200

# Combine for maximum speed
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 15 --max-pods 50
```

### When to Use Each Option

| Cluster Size | Easiest (Auto-Optimized) | Manual Tuning | Speed | Coverage |
|--------------|--------------------------|---------------|-------|----------|
| **Any size** | `kubectl recon -A` ⭐ | Auto-detected | Auto-tuned | 100% |
| < 50 pods | `kubectl recon -A` | `kubectl recon -A --comprehensive --offline-only` | Fast | 100% |
| 50-200 pods | `kubectl recon -A` | `kubectl recon -A --comprehensive --offline-only --parallel-workers 15` | Faster | 100% |
| 200-500 pods | `kubectl recon -A` | `kubectl recon -A --comprehensive --offline-only --namespace-batch` | Much faster | 100% |
| 500+ pods | `kubectl recon -A` | `kubectl recon -A --comprehensive --offline-only --namespace-batch --max-pods 100` | Fastest | Sampled |

**⭐ Recommended:** Just use `kubectl recon -A` - the tool automatically applies optimal settings!

**Note:** AI-powered full cluster scans (without `--offline-only`) are not recommended for clusters > 100 pods due to API rate limits. Use namespace-batch + offline mode instead.

## Permissions Required

### Namespace-Level Access (Minimum)
```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: kubectl-recon
rules:
- apiGroups: [""]
  resources: ["pods", "pods/log", "events", "secrets", "configmaps", "services"]
  verbs: ["get", "list"]
- apiGroups: ["apps"]
  resources: ["deployments", "statefulsets", "daemonsets"]
  verbs: ["get", "list"]
- apiGroups: ["networking.k8s.io"]
  resources: ["networkpolicies", "ingresses"]
  verbs: ["get", "list"]
```

### Cluster-Admin Access (Recommended)
For comprehensive audits including cluster roles, nodes, and webhooks.

## Output Example

### Offline Mode
```
🔒 Running comprehensive pod security scan...

--- OFFLINE POD SECURITY SCAN ---
Scanned 15 of 15 pods. Found 42 potential security issues:

### CRITICAL (3 issues)
🚨 production/api-gateway[nginx]: PRIVILEGED container - Has full access to host devices
🚨 production/monitor[prometheus]: Mounts SENSITIVE host path '/var/run/docker.sock'
🚨 production/admin[admin]: Uses HOST NETWORK - Can access host's network stack

### HIGH (8 issues)
⚠️  production/api[api]: Running as ROOT (UID 0) - Compromise could lead to escape
⚠️  production/worker[worker]: Using ':latest' tag - Unpredictable deployments
...

--- CHECKS PERFORMED ---
✓ Privileged containers and host namespace access
✓ Running as root (UID 0) and privilege escalation
✓ Linux capabilities (dangerous capabilities added)
...
```

### AI Analysis Mode
```markdown
# Executive Summary

The production namespace exhibits **3 CRITICAL** and **8 HIGH** severity security
issues that require immediate attention...

## Reconnaissance Summary

**Exposed Services:**
- LoadBalancer: api-gateway (54.123.45.67:443) - Public HTTPS endpoint
- NodePort: metrics (30090) - Prometheus metrics exposed on all nodes

**Attack Surface:**
- 3 privileged containers with host access
- 2 pods mounting Docker socket (container escape vector)
...

## Detailed Findings

### 1. Privileged Container with Docker Socket Access
**Severity:** CRITICAL
**Affected:** production/monitor[prometheus]

**Description:**
Container runs with privileged: true AND mounts /var/run/docker.sock...

**Attack Scenario:**
1. Attacker compromises Prometheus container
2. Uses docker socket to spawn privileged container
3. Escapes to host system with root access
4. Pivots to other nodes in cluster

**Remediation:**
```yaml
securityContext:
  privileged: false
  runAsNonRoot: true
  runAsUser: 65534
  capabilities:
    drop:
    - ALL
```
...
```

## Limitations

- **Static analysis only**: Checks configurations, not runtime behavior
- **Snapshot in time**: Results reflect cluster state at scan time
- **No CVE scanning**: Doesn't scan container images for vulnerabilities (use Trivy, Grype)
- **No network testing**: Doesn't perform active penetration testing (use kube-hunter)

## Comparison with Other Tools

| Tool | kubectl-recon | kube-bench | kube-hunter | Polaris | Trivy |
|------|----------------|------------|-------------|---------|-------|
| Pod security | ✅ | ❌ | ❌ | ✅ | ❌ |
| RBAC analysis | ✅ | ✅ | ✅ | ❌ | ❌ |
| Log scanning | ✅ | ❌ | ❌ | ❌ | ❌ |
| AI insights | ✅ | ❌ | ❌ | ❌ | ❌ |
| CIS benchmarks | ❌ | ✅ | ❌ | ❌ | ❌ |
| Active scanning | ❌ | ❌ | ✅ | ❌ | ❌ |
| CVE scanning | ❌ | ❌ | ❌ | ❌ | ✅ |
| Offline mode | ✅ | ✅ | ❌ | ✅ | ✅ |
| No install | ✅ | ❌ | ❌ | ❌ | ❌ |

## FAQ

**Q: Do I need a Gemini API key?**
A: Only for full AI analysis. Use `--offline-only` flag for local scans without API key.

**Q: Does this send my cluster data to Google?**
A: Only in full AI mode. Offline mode (`--offline-only`) keeps all data local.

**Q: Is this free?**
A: Offline scans are 100% free. AI analysis uses Gemini API (see [pricing](https://ai.google.dev/pricing)).

**Q: Can I run this in CI/CD?**
A: Yes! Use `--offline-only` for fast, free scans in pipelines.

**Q: What about air-gapped clusters?**
A: Use `--offline-only` mode - works without internet access.

**Q: How is this different from kube-bench?**
A: kube-bench checks CIS benchmarks (node config). kubectl-recon checks pod/RBAC/secrets with AI insights.

**Q: Does this replace other security tools?**
A: No, it complements them. Use with Trivy (CVE), kube-bench (CIS), network policies, etc.

## Troubleshooting

See [USAGE_EXAMPLES.md](USAGE_EXAMPLES.md#troubleshooting) for common issues and solutions.

## Contributing

Contributions welcome! Areas for improvement:
- Additional security checks
- More log patterns
- Enhanced AI prompts
- OpenShift-specific checks
- Support for other AI models

## Security Notice

This tool is designed for **authorized security assessments only**. Only use on:
- Clusters you own
- Clusters you have explicit permission to audit
- Authorized penetration testing engagements
- CTF competitions and lab environments

Unauthorized access to computer systems is illegal.

## License

MIT License - see LICENSE file

## Credits

Created for security professionals, DevOps engineers, and SREs managing Kubernetes and OpenShift clusters.

Powered by [Google Gemini AI](https://ai.google.dev/).
