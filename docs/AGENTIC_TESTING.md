# Agentic Security Testing

mango supports agentic penetration testing workflows where an AI agent (Claude via MCP, or Gemini via API) iteratively scans, verifies, and analyzes cluster security. The agent decides what to probe next based on what it finds.

## How It Works

The tool provides structured scan data. The AI provides the analysis. The workflow is iterative:

```
analyze() → identify high-risk findings → verify() → active_recon() if needed → report
```

### CLI Workflow

```bash
# Step 1: Scan everything, verify findings, chain attack paths
oc mango -n production --offline-only --verify --attack-paths --format all -o report

# Step 2: Active recon on interesting namespaces
oc mango -n production --active-recon --offline-only --format json

# Step 3: Deep dive into a concerning operator
oc mango --operator cluster-monitoring-operator --offline-only --verify --attack-paths --format all -o operator-report
```

### Claude Code Workflow (MCP)

Register the MCP server, then ask Claude to assess your cluster:

```bash
claude mcp add mango -- python /path/to/mcp_server.py
```

Claude has 20 tools available. The typical flow:

1. **`analyze(namespace="production")`** — full scan with compliance context, attack paths, exploitability metadata, and analysis framework. This is the starting point.

2. **Review findings** — Claude identifies the highest-risk items (CRITICAL findings, attack paths with multiple steps, overpermissioned SAs). Each finding includes attacker perspective and prerequisites.

3. **`verify(findings_json=<critical findings>)`** — confirm high-risk findings at runtime. Tags each as CONFIRMED (verified via `oc auth can-i` or pod spec check) or POTENTIAL (config-based, not runtime-verified).

4. **`active_recon(namespace="production")`** — if the analysis reveals network exposure, metadata risk, or cross-namespace concerns, deploy an ephemeral pod to test from inside the cluster.

5. **`scan_tenant_isolation(namespace="production")`** — if it's a shared cluster, test namespace isolation: SA cross-namespace access matrix, webhook scope, resource quotas, network isolation.

6. **`scan_tenant_test(target_namespace="production", tenant_namespace="staging")`** — deploy a simulated attacker tenant pod and prove isolation from a real neighbor perspective.

7. **`scan_external_surface(namespace="production", cluster_wide=True)`** — gather external attack surface: Routes, Ingresses, NodePorts, cluster endpoints, technology-specific paths. Output ready for Nuclei/nmap/Burp.

8. **`scan_operator(operator_name="cluster-monitoring-operator")`** — if a concerning operator SA is found, map its full blast radius across all namespaces.

9. **`test_operator_escalation(operator_name="cluster-monitoring-operator")`** — test whether operator CRDs can be abused for privilege escalation. Checks CR creation permissions, CRD schema for exploitable fields, and exposed SA chains.

10. **`prove_exploit(operator_name, dry_run=True)`** — safely demonstrate an exploitation chain end-to-end. Creates a minimal test CR, observes operator reconciliation, captures evidence, and cleans up.

11. **`test_webhooks(operator_name)`** — test whether admission webhooks actually block dangerous CR fields. Reports BLOCKED vs NOT BLOCKED for each exploitable field.

12. **`scan_all_operators()`** — scan every operator in the cluster, map combined RBAC, find cross-operator attack chains (shared namespaces, CRD manipulation across operators, cross-operator pod exec).

13. **`test_persistence(operator_name)`** — test whether compromised operator SAs can establish persistent cluster access. Checks RBAC backdoors (ClusterRoleBinding creation), webhook injection, OLM subscription tampering, and hostPath persistence.

14. **Produce report** — Claude combines all data into a structured report with CONFIRMED/POTENTIAL tags, attack paths, exploitability context, compliance references, evidence trail, and remediation guidance.

## Verification Agent

The `--verify` flag (or MCP `verify` tool) takes scan findings and confirms them using safe runtime probes.

### What gets verified

| Finding type | Verification method | Result |
|-------------|-------------------|--------|
| Privileged container (K8S-SEC-001) | Re-read running pod spec | CONFIRMED if `privileged: true` at runtime |
| Host network (K8S-SEC-002) | Re-read running pod spec | CONFIRMED if `hostNetwork: true` at runtime |
| Host PID (K8S-SEC-003) | Re-read running pod spec | CONFIRMED if `hostPID: true` at runtime |
| SA secret access (K8S-SEC-030) | `oc auth can-i list secrets --as=system:serviceaccount:NS:SA` | CONFIRMED if `yes` |
| Cluster-admin binding (K8S-SEC-031) | `oc auth can-i '*' '*' --as=...` | CONFIRMED if `yes` |
| Wildcard RBAC (K8S-SEC-032) | `oc auth can-i list '*' --as=...` | CONFIRMED if `yes` |
| Escalation perms (K8S-SEC-033) | `oc auth can-i bind clusterroles --as=...` | CONFIRMED if `yes` |
| Active recon findings (K8S-SEC-020–029) | Already probed at runtime | Auto-tagged CONFIRMED |
| All other findings | Config-based, no runtime check | Stay POTENTIAL |

### Example output

```json
{
  "severity": "IMPORTANT",
  "rule_id": "K8S-SEC-030",
  "check_type": "OverpermissionedServiceAccount",
  "message": "SA has cluster-wide secret read access via role 'kube-state-metrics'",
  "verification_status": "CONFIRMED",
  "verification_evidence": "oc auth can-i list secrets --as=...:kube-state-metrics = yes"
}
```

## Attack Path Chaining

The `--attack-paths` flag (or automatically included in the MCP `analyze` tool) correlates flat findings into exploitation sequences.

### Templates

| Path | Required findings | Risk | Impact |
|------|------------------|------|--------|
| Container Escape | Privileged + host path | CRITICAL | Full node compromise |
| Network Sniffing | Host network (+ host PID) | CRITICAL | Traffic interception, kubelet access |
| Secret Exfiltration | SA secret access + unrestricted egress | CRITICAL | Credentials exfiltrated externally |
| Cluster Admin Takeover | Cluster-admin binding | CRITICAL | Full cluster control |
| Privilege Escalation | Root container + overpermissioned SA | HIGH | Credential theft via SA token |
| Lateral Movement | Cross-namespace access (+ overpermissioned SA) | HIGH | Pivot to other namespaces |
| Operator RBAC Manipulation | Operator SA RBAC modification | CRITICAL | Persistent cluster-admin via new bindings |
| Metadata Credential Theft | Metadata service accessible | CRITICAL | Cloud IAM credentials stolen |
| CR Privilege Escalation | Exploitable CRD field + CR create perms | CRITICAL | Privileged workload via operator |
| CRD Schema Abuse | CRD with image/command fields + no webhook | HIGH | Arbitrary code via operator reconciliation |
| Exposed SA Chain | Workload SA can create CRs + operator has cluster-admin | CRITICAL | Cluster-admin via operator chain |
| Config Injection | Writable operator ConfigMap + operator watches config | HIGH | Operator behavior manipulation |

### How it works

1. Findings are indexed by pod — all findings for the same pod are grouped
2. Templates are matched against the grouped findings — e.g., if a pod has both K8S-SEC-001 (privileged) and K8S-SEC-006 (host path), the "Container Escape" template matches
3. Namespace-level patterns are also checked — e.g., if a namespace has both SA secret access and unrestricted egress findings on different pods, the "Secret Exfiltration" path is identified
4. Paths are scored by severity and chain length, then ranked

### Example output

```
AP-001 [CRITICAL] Container Escape via Privileged + Host Filesystem
  Entry: openshift-monitoring/node-exporter-2nx84
  Step 1: Compromise pod via application vulnerability (K8S-SEC-001)
  Step 2: Use privileged access to bypass security controls (K8S-SEC-006)
  Step 3: Access host filesystem via mounted sensitive path
  Step 4: Escape container, read host credentials, pivot to other nodes
  Impact: Full node compromise

AP-007 [CRITICAL] Operator RBAC Manipulation
  Entry: openshift-monitoring/cluster-monitoring-operator
  Step 1: Compromise operator pod or its service account token
  Step 2: Use RBAC manipulation permissions to create new ClusterRoleBindings
  Step 3: Grant cluster-admin to attacker-controlled service account
  Step 4: Maintain persistent cluster access
  Impact: Persistent cluster admin access
```

## Operator Resilience

When scanning operators (`--operator`), the tool also assesses availability and resilience:

| Check | Finding | Severity |
|-------|---------|----------|
| Single replica | No HA — operator is a single point of failure | Moderate |
| No PodDisruptionBudget | Can be evicted during node maintenance | Low |
| No resource limits | Resource starvation DoS risk | Moderate |
| No liveness probe | Cluster cannot detect and restart unhealthy operator | Low |
| No readiness probe | May receive traffic before ready | Low |

These appear in the operator access map report and as findings in JSON/SARIF output.

## MCP Tools Reference

| Tool | Purpose | Side effects |
|------|---------|-------------|
| `analyze` | Full scan + compliance context + attack paths + analysis framework | None (read-only) |
| `verify` | Confirm findings via `oc auth can-i` and pod spec checks | None (read-only) |
| `scan_pods` | Pod security configuration audit (40+ checks) | None |
| `scan_logs` | Log secret/credential scanning | None |
| `scan_rbac` | RBAC analysis (SA permissions, cluster-admin bindings) | None |
| `scan_network_policies` | NetworkPolicy coverage, PSA labels, SCC usage | None |
| `check_events` | Warning event monitoring | None |
| `recon` | Pentesting reconnaissance data | None |
| `get_cluster_info` | Resource inventory and permission gaps | None |
| `full_scan` | Combined scan (pods + logs + events + optional recon) | None |
| `scan_operator` | Operator blast radius analysis | None |
| `active_recon` | Deploy ephemeral pod for internal probing | **Creates/deletes a pod** |
| `test_operator_escalation` | Test operator CRDs for privilege escalation vectors | None (read-only) |
| `prove_exploit` | Safely demonstrate an exploitation chain with evidence | **Creates/deletes test CR** |
| `test_webhooks` | Test if admission webhooks block dangerous CR fields | **Creates/deletes test CRs** |
| `scan_all_operators` | Cluster-wide operator census + cross-operator attack chains | None (read-only) |
| `test_persistence` | Test if compromised SAs can establish persistent access (RBAC backdoors, webhooks, subscriptions, hostPath) | None (auth-can-i only) |
| `scan_tenant_isolation` | Multi-tenancy isolation checks: SA matrix, webhook scope, quotas, network isolation | None (read-only) |
| `scan_tenant_test` | Deploy simulated attacker tenant pod to prove namespace isolation | **Creates/deletes pod (+ temp namespace)** |
| `scan_external_surface` | Gather external attack surface: Routes, Ingresses, NodePorts, cluster endpoints | None (read-only) |
| `set_kubeconfig` | Optionally override kubeconfig path for this session (default: uses oc/kubectl default) | None (session config only) |

All tools return structured JSON with consistent envelopes including scan metadata, findings, exploitability context, and compliance references.

`set_kubeconfig` is completely optional — by default mango uses whatever kubeconfig oc/kubectl would normally use. Only call it if you need to point to a specific kubeconfig file at runtime. Does not modify any files.

## Evidence Trail

All tool calls that verify, confirm, or test findings produce structured evidence items with timestamps. The evidence trail is:
- Included in markdown reports as an "Evidence Trail" section
- Available in MCP `analyze()` responses as `evidence_trail` and `evidence_summary`
- Each item has: timestamp, action, result, status (CONFIRMED/POTENTIAL/MITIGATED/OBSERVED), finding_id, source tool

This makes every claim in the report auditable -- reviewers can trace exactly what was tested, when, and what the result was.

## Engagement State

Real pentests span multiple sessions. `--save-engagement` persists findings, evidence, hypotheses, and attack paths to `.mango-engagement/state.json`. `--resume` loads prior state and merges new results.

### Multi-Cluster Tracking

Each session records the active cluster (kube context, API server URL). When you resume on a different cluster, it's tracked separately. The investigation trail shows which cluster each session ran against.

### Auto-Save on Crash

If the cluster becomes unreachable or you interrupt with Ctrl-C, engagement state is automatically saved. Resume with `--resume` — no progress lost.

### Investigation Trail

Reports include an Investigation Trail section showing:
- All sessions with timestamps, targets, and cluster identity
- Hypotheses tested and their outcomes
- Remaining hypotheses to investigate
- Finding status changes (POTENTIAL -> CONFIRMED transitions across sessions)
- Finding and evidence counts per session

### Evidence Storage

Evidence is persisted to `evidence.json` alongside `state.json` in the engagement directory. Each evidence item includes timestamp, action, result, status, and finding ID — providing a complete audit trail across sessions.

### Agent Context Replay

AI agents can save analysis context (`save_agent_context()`) with summaries, key findings, and recommended next steps. On session resume, the prior context is available via `format_agent_context()` so the AI can pick up where it left off.

### Autonomous Workflow

`--auto-engage` runs the full pentest workflow in one command:

```bash
# Autonomous mode: scan + verify + attack-paths + prove-exploit + test-persistence + report
oc mango --operator target-operator --auto-engage
```

This enables `--verify`, `--attack-paths`, `--prove-exploit`, `--test-persistence`, and `--save-engagement` automatically, producing a complete assessment in all output formats.

### Manual Workflow

```bash
# Session 1: Initial scan
oc mango --operator target-operator --save-engagement --offline-only --verify --attack-paths -o report --format all

# Session 2: Deeper testing on same or different cluster
oc mango --operator target-operator --save-engagement --resume --active-recon --prove-exploit --offline-only -o report --format all

# Session 3: Compare against baseline to validate fixes
oc mango --operator target-operator --save-engagement --resume --baseline report.json --offline-only -o final --format all
```
