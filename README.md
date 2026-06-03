<p align="center">
  <img src="logo_by_gemini.png" alt="mango — OpenShift Penetration Testing Tool" width="600">
</p>

AI-powered penetration testing platform for OpenShift/Kubernetes operators. Autonomous scanning, operator exploitation testing, container privilege escalation detection, persistence analysis, and PTES-aligned reporting. Works with Claude (MCP plugin) or Gemini (API), on ROSA, ARO, or any Kubernetes cluster.

## Quick Start

### Option 1: Claude Code Plugin (Recommended)

Claude provides the AI analysis — no Gemini API key needed.

```bash
# Register the MCP server
claude mcp add mango -- python /path/to/mcp_server.py

# Then ask Claude:
# "Analyze the security of openshift-monitoring"
# "Scan the cluster-monitoring-operator and verify critical findings"
# "Run active recon on kube-system"
```

### Option 2: oc/kubectl Plugin

```bash
# Install as oc plugin
sudo cp mango.py /usr/local/bin/oc-mango

# Scan a namespace
oc mango -n production -o report --format all

# Scan an operator
oc mango --operator cluster-monitoring-operator -o report --format all

# Pipeline gate
oc mango -n production --fail-on CRITICAL
```

### Option 3: Standalone Python

```bash
# Run directly — no installation needed
python3 mango.py -n production -o report --format all

# Works anywhere Python 3.7+ and oc/kubectl are available
```

If `GEMINI_API_KEY` is set, the standalone CLI uses Gemini for AI analysis. Otherwise it runs offline automatically.

### Requirements

- Python 3.7+
- `oc` or `kubectl` CLI configured and authenticated

## What Gets Checked

All checks run by default. Use `--checks` or `--skip` for granular control.

| Check | What it does | SARIF Rules |
|-------|-------------|-------------|
| **pods** | 40+ pod security checks (privileged, hostNetwork, root, capabilities, resource limits, probes, images) | K8S-SEC-001–009 |
| **logs** | Scans pod logs for leaked secrets, AWS keys, API tokens, private keys | K8S-SEC-010 |
| **network** | NetworkPolicy coverage, missing default-deny | K8S-SEC-011 |
| **psa** | Pod Security Admission label enforcement (vanilla K8s only — skipped on OpenShift where SCCs apply) | K8S-SEC-013 |
| **scc** | OpenShift SCC usage (privileged, anyuid, hostaccess) — skipped on vanilla K8s | K8S-SEC-012 |
| **rbac** | Overpermissioned SAs, cluster-admin bindings, wildcard roles, escalation verbs | K8S-SEC-030–033 |
| **events** | Warning events (CrashLoops, OOMKilled, FailedMount) | — |
| **recon** | Attack surface mapping (exposed services, ingresses, secrets, technologies) | — |

### Active Recon (`--active-recon`)

Deploys an ephemeral pod inside the cluster and probes from the attacker's perspective:

| Check | What it detects | SARIF Rules |
|-------|----------------|-------------|
| Cloud metadata | AWS/Azure/GCP metadata service accessible from pod | K8S-SEC-020 |
| SA token perms | Actual API access vs declared RBAC | K8S-SEC-023 |
| Egress | Unrestricted outbound internet access | K8S-SEC-027 |
| Kubelet API | Kubelet reachable from pod (10250/10255) | K8S-SEC-026 |
| Cross-namespace | Services in other namespaces reachable | K8S-SEC-024 |
| TLS validation | Expired certs, weak ciphers on internal services | K8S-SEC-021 |
| Plaintext | Internal services accepting unencrypted HTTP | K8S-SEC-025 |
| Undeclared ports | Open ports not in container spec (nmap from recon pod, complements ss inside target) | — |

**Container Privesc (exec into target pods):**

| Check | What it detects | SARIF Rules |
|-------|----------------|-------------|
| SUID binaries | Exploitable SUID/SGID binaries (GTFOBins cross-reference) | K8S-SEC-060 |
| Capabilities | Effective capabilities decoded from /proc (escape vs network vs privesc) | K8S-SEC-061 |
| File capabilities | Binaries with setcap caps (cap_setuid, cap_sys_admin) — bypasses container CapEff | K8S-SEC-101 |
| Credential hunting | Cloud creds (AWS/Azure/GCP), SSH keys, app configs, .git repos, shell history, DB creds | K8S-SEC-102–107 |
| Writable auth files | Writable /etc/passwd, /etc/shadow (add root user) | K8S-SEC-062 |
| Writable persistence | Writable cron, sudoers, SSH, systemd dirs | K8S-SEC-062 |
| Container escape vectors | core_pattern, sysrq, ld.so.preload, cgroup release_agent | K8S-SEC-062/063 |
| Block devices | Host /dev/sda, /dev/nvme accessible | K8S-SEC-063 |
| Runtime sockets | Docker/CRI-O/containerd socket mounted | K8S-SEC-063 |
| Listening ports | ss/netstat from inside target pod (undeclared listeners) | — |
| Kernel version | Kernel version for container escape CVE lookup | — |
| Credentials | Credential env vars exposed inside container | — |
| SELinux context | SELinux label (spc_t = full host access) | — |
| Seccomp profile | Seccomp filter status (disabled = all syscalls) | — |
| Writable bind mounts | Mounts without nosuid (SUID binary planting) | — |
| Host PID/Network | Runtime confirmation of host namespace access | — |
| SA token type | Legacy vs bound/projected token | — |
| Runtime detection | CRI-O/containerd/Docker identification | — |

Use `--dry-run` to preview without deploying. Use `--recon-image` to specify a custom image.

### Multi-Tenancy Isolation (`--tenant-isolation`, `--tenant-test`)

Tests namespace isolation between tenants on shared clusters:

| Check | What it tests | Rules |
|-------|--------------|-------|
| SA isolation matrix | Can SAs in namespace A access secrets/pods/exec in namespace B? | K8S-SEC-084 |
| Webhook scope | Do tenant webhooks apply cluster-wide? | K8S-SEC-087 |
| Resource quotas | ResourceQuota and LimitRange per tenant | K8S-SEC-088/089 |
| Node scheduling | Tenants constrained to node pools? | K8S-SEC-090 |
| Network isolation | Default-deny per tenant, cross-tenant allow rules | K8S-SEC-093/094 |
| Cross-NS references | Ingress annotation interference, ExternalName cross-references | K8S-SEC-091/092 |
| **Simulated attacker** | Deploy pod as neighbor tenant, prove API + network isolation | K8S-SEC-085/086 |

See [Tenant Isolation Testing](docs/TENANT_ISOLATION.md) for details.

### External Surface Intelligence (`--external-surface`)

Gathers external attack surface from inside the cluster for targeted external testing:
- Routes, Ingresses, NodePort/LoadBalancer services
- Cluster endpoints (API server, console, OAuth, registry)
- Technology-specific unauthenticated paths (Prometheus, Grafana, ArgoCD, Jenkins)
- **Tool-ready output**: hostname list (Nuclei/ffuf), nmap command, URL list (Burp)

See [External Surface Intelligence](docs/EXTERNAL_SURFACE.md) for details.

### Control Plane Scanning

Checks managed control plane configuration and tests 7 managed service attack scenarios:
- Audit logging, ingress TLS, proxy config, node isolation
- OAuth client injection, MachineConfig tampering, alert suppression, image registry redirect

See [Control Plane Scanning](docs/CONTROL_PLANE.md) for details.

### Exploitability Metadata

Every finding includes attacker perspective (external, tenant, compromised pod, insider) and prerequisites (pod compromise, SA token theft, etc.) so pentesters can filter by their current access level.

See [Exploitability Metadata](docs/EXPLOITABILITY.md) for details.

### Operator Scanning (`--operator`)

```bash
oc mango --list-operators                          # all operators cluster-wide
oc mango --list-operators -n openshift-monitoring  # operators in a specific namespace
oc mango --operator cluster-monitoring-operator    # scan a specific operator
```

Discovers the operator's full blast radius:
- ServiceAccount and RBAC graph (ClusterRoleBindings, RoleBindings, dangerous permissions)
- CRDs owned (via OLM CSV or label heuristics)
- Webhooks registered
- Operand namespaces
- RBAC drift (CSV declared vs actual)
- Supply chain (catalog, channel, InstallPlan approval)
- Availability (replicas, PDB, resource limits, probes)
- Blast radius score (Critical/Important/Moderate/Low)

Then scans all discovered namespaces with every check. Works with `--target-brief` for operator-scoped attack surface mapping.

**Operator exploitation analysis:** CRD schema analysis for exploitable fields (privileged, hostPath, image injection), exposed SA-to-operator
chain tracing, and safe exploit demonstration via `prove_exploit`.

### Verification (`--verify`)

Tags findings as CONFIRMED or POTENTIAL using runtime probes:
- Pod spec checks confirm privileged/hostNetwork/hostPID at runtime
- `oc auth can-i` confirms actual SA permissions
- Active recon findings auto-tagged CONFIRMED

### Attack Paths (`--attack-paths`)

Correlates findings into exploitation sequences:
```
AP-001 [CRITICAL] Container Escape via Privileged + Host Filesystem
  Entry: openshift-monitoring/node-exporter
  Step 1: Compromise pod via application vulnerability
  Step 2: Use privileged access to bypass security controls
  Step 3: Access host filesystem via mounted root path
  Step 4: Escape container, read host credentials, pivot to other nodes
  Impact: Full node compromise
```

14 templates covering container escape, network pivoting, secret exfiltration, RBAC escalation, lateral movement, persistence, and 6 operator-specific attack
paths (CR privilege escalation, CRD schema abuse, exposed SA chaining, config injection).

## Output

```bash
# All formats at once (nmap -oA style)
oc mango -n production -o report --format all
# Produces: report.md, report.sarif, report.json

# JSON to stdout (for piping)
oc mango -n production --format json | jq .summary

# SARIF for CI/CD (GitHub Code Scanning, GitLab SAST, Azure DevOps)
oc mango -n production --format sarif -o results.sarif

# Pipeline gate — exit code 2 on policy violation
oc mango -n production --fail-on CRITICAL
```

### Compliance Mapping

Every finding maps to 7 compliance frameworks:
- **NIST 800-53** control IDs with descriptions and documentation URLs
- **FedRAMP** baseline levels (Low/Moderate/High)
- **CIS Kubernetes Benchmark** sections
- **NSA/CISA** Kubernetes Hardening Guide
- **PCI DSS 4.0** including Req 11.4 penetration/segmentation testing
- **HIPAA** Security Rule 164.312 safeguards
- **SOC 2** Trust Service Criteria (CC4, CC6, CC7)

## Claude Code Plugin (MCP)

When used in Claude Code, Claude provides the AI analysis — no Gemini API key needed.

```bash
claude mcp add mango -- python /path/to/mcp_server.py
```

21 MCP tools: `analyze`, `verify`, `scan_pods`, `scan_logs`, `scan_rbac`, `scan_network_policies`, `check_events`, `recon`, `get_cluster_info`,
`full_scan`, `scan_operator`, `active_recon`, `test_operator_escalation`, `prove_exploit`, `test_webhooks`, `scan_all_operators`, `test_persistence`,
`scan_tenant_isolation`, `scan_tenant_test`, `scan_external_surface`, `set_kubeconfig` (optional — override kubeconfig path at runtime).

The `analyze` tool provides structured findings with compliance context, attack path chaining, and exploitability metadata. Claude's workflow: `analyze()` → `verify()` high-risk findings → `active_recon()` → `scan_tenant_isolation()` if shared cluster → produce report.

See [Agentic Testing Guide](docs/AGENTIC_TESTING.md) for full workflow documentation.

| Method | AI Provider | Setup |
|--------|------------|-------|
| Claude Code + MCP | Claude | Register MCP server |
| Standalone CLI | Gemini | Set `GEMINI_API_KEY` |

## All Flags

```
Target:
  -n, --namespace NS       Namespace to audit (default: default)
  -A, --all-namespaces     All namespaces (requires cluster-admin)
  --no-cluster-scope       Skip cluster-scoped resources
  --operator NAME          Scan by operator deployment name
  --list-operators         List available operators
  --scan-all-operators     Scan every operator, map combined RBAC, find cross-operator chains

Checks:
  --checks LIST            Only run these: pods,logs,network,psa,scc,events,recon,rbac
  --skip LIST              Skip these from defaults

Active Recon:
  --active-recon           Deploy ephemeral pod for internal probing
  --recon-image IMAGE      Custom recon pod image (default: alpine/curl:latest)
  --recon-timeout N        Recon pod timeout in seconds (default: 120)
  --dry-run                Preview recon pod spec without deploying
  --prove-exploit          Run safe exploit demonstrations on operator CRDs
  --no-dry-run             Execute exploit demos live (creates/cleans up test CRs)
  --test-persistence       Test if attacker can establish persistent access (RBAC backdoors, webhooks, subscription tampering, hostPath)
  --quick                  Quick recon: fast attack surface enumeration with testing guidance
  --full                   Full assessment: verify + attack-paths + active-recon + target-brief + all formats
  --exploit                Exploitation testing: prove-exploit + test-persistence
  --external-surface       Gather cluster-wide external attack surface (Routes, NodePorts, LBs, API server, console)
  --tenant-isolation       Passive multi-tenancy checks: SA isolation matrix, webhook scope, quotas, network isolation
  --tenant-test            Deploy simulated attacker tenant pod to prove isolation
  --tenant-ns NAME         Use existing namespace as attacker (with --tenant-test)
  --tenant-namespaces LIST Explicit list of tenant namespaces to test
  --auto-engage            Full autonomous pentest (scan + verify + active-recon + exploit + persistence + report)

Analysis:
  --baseline FILE          Compare against a previous JSON scan to show fixed/new/unchanged findings
  --min-severity LEVEL     Only show findings at or above this severity in console output
  --verify                 Confirm findings via oc auth can-i and pod spec checks
  --attack-paths           Correlate findings into exploitation sequences
  --offline-only           Force offline mode (no AI API calls)
  --target-brief           Add target brief section (attack surface, testing commands, engagement guidance)
  --verbose                Detailed explanations with compliance references
  --full-output            No truncation

Engagement:
  --save-engagement        Save state to .mango-engagement/ for multi-session pentesting
  --resume                 Resume a prior engagement, merging new findings with prior sessions
  --engagement-dir DIR     Custom engagement directory (default: .mango-engagement)
  --note TEXT              Add a note to the engagement (scope clarification, accepted risk, etc.)

Output:
  --format {markdown,json,sarif,all}   Output format (default: markdown)
  -o FILE                  Save to file. With --format all, basename produces .md/.sarif/.json
  --fail-on SEVERITY       Exit 2 if findings at or above SEVERITY

Performance:
  --parallel-workers N     Parallel pod/log scanners (default: 10)
  --max-pods N             Max pods to scan (default: unlimited)
  --batch-size N           AI analysis chunk size
  --concurrency N          Concurrent AI batches
  --namespace-batch        Process namespaces one at a time for -A

Config:
  --model MODEL            Gemini model (CLI only, not needed for Claude)
  --config FILE            Config file (default: ~/.mango.yaml)
  --log-patterns FILE      Custom log regex patterns
  --log-tail N             Log lines to scan per pod (default: 50)
  --version                Show version
```

## Permissions

**Minimum (namespace-level):** get/list on pods, pods/log, events, secrets, services, deployments, networkpolicies, ingresses.

**Recommended:** cluster-admin for full RBAC analysis, node enumeration, and operator scanning.

## Security Notice

For authorized security assessments only. Only use on clusters you own or have explicit permission to audit.

## License

MIT
