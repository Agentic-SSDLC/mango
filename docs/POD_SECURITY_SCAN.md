# Pod Security Scanning

Checks running pods for 40+ security misconfigurations, vulnerabilities, and hardening gaps.

## Usage

```bash
# All checks including pod security run by default
oc recon -n production -o report --format all

# Pod security checks only
oc recon -n production --checks pods

# Verify findings at runtime
oc recon -n production --checks pods --verify

# With attack path analysis
oc recon -n production --checks pods --attack-paths --format json
```

## What Gets Checked

### CRITICAL Severity

| Check | What it detects | Impact |
|-------|----------------|--------|
| Privileged containers | `privileged: true` | Full host device access, container escape |
| Host network | `hostNetwork: true` | Network sniffing, kubelet access |
| Host PID | `hostPID: true` | See/kill host processes |
| Dangerous capabilities | SYS_ADMIN, SYS_MODULE, SYS_RAWIO, SYS_PTRACE, NET_ADMIN, etc. | Kernel manipulation, container escape |
| Sensitive host paths | Mounts of `/`, `/etc`, `/var/run/docker.sock`, `/proc`, `/sys`, `/dev` | Host filesystem access |

### HIGH Severity

| Check | What it detects | Impact |
|-------|----------------|--------|
| Running as root | `runAsUser: 0` | Easier privilege escalation |
| Privilege escalation | `allowPrivilegeEscalation: true` | Setuid binary exploitation |
| Latest/untagged images | `:latest` tag or no tag | Unpredictable deployments |
| Host IPC | `hostIPC: true` | Shared memory access |
| Secrets in env vars | Plain password/token/key values in env | Credential exposure |

### MEDIUM Severity

| Check | What it detects | Impact |
|-------|----------------|--------|
| No runAsUser | Neither pod nor container sets user | May default to root |
| Capabilities not dropped | Missing `drop: ["ALL"]` | Unnecessary kernel access |
| No resource limits | Missing `resources.limits` | DoS via resource exhaustion |
| Public registries | Images from docker.io | Untrusted image source |
| Default service account | Using `default` SA | May have unnecessary permissions |
| Image not digest-pinned | No `@sha256:` | Tag can be overwritten |
| imagePullPolicy Never | Container won't get security updates | Stale/vulnerable images |

### LOW Severity

| Check | What it detects | Impact |
|-------|----------------|--------|
| Writable root filesystem | Missing `readOnlyRootFilesystem` | Increased attack surface |
| No liveness/readiness probes | Missing health checks | Undetected failures |
| SA token auto-mounted | Token available when not needed | Unnecessary API access |
| No AppArmor/seccomp profile | Missing security profiles | Reduced defense-in-depth |

## Example Output

```
--- OFFLINE POD SECURITY SCAN ---
Scanned 19 of 19 pods. Found 313 potential security issues:

### CRITICAL (12 issues)
🚨 openshift-monitoring/node-exporter-2nx84: Uses HOST NETWORK
🚨 openshift-monitoring/node-exporter-2nx84: Uses HOST PID namespace
🚨 openshift-monitoring/node-exporter-2nx84[init-textfile]: PRIVILEGED container
🚨 openshift-monitoring/node-exporter-2nx84: Mounts SENSITIVE host path '/'

### HIGH (2 issues)
⚠️  openshift-monitoring/node-exporter-2nx84[init-textfile]: Running as ROOT (UID 0)
```

## AI Integration

Pod security findings are included in AI analysis via both paths:

- **Claude (MCP)**: `analyze()` tool returns findings with compliance context. Claude provides attack scenarios, remediation YAML, and prioritization.
- **Gemini (CLI)**: findings are sent with the compliance reference database. Gemini provides a structured report with the same depth.

Both AI paths receive the same compliance mapping (NIST 800-53, FedRAMP, CIS, NSA/CISA) for each finding.

## Best Practices

1. Run as part of every deployment pipeline with `--fail-on CRITICAL`
2. Use `--verify` to confirm CRITICAL findings at runtime
3. Use `--attack-paths` to understand how findings chain together
4. Save reports with `--format all -o` to track improvements over time
5. Use `--no-cluster-scope` when testing with namespace-only permissions
