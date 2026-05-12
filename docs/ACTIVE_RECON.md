# Active Reconnaissance

Deploys an ephemeral pod inside the cluster to test what an attacker can actually do from within the network. This is the attacker's perspective — config-based scanning tells you what's misconfigured, active recon tells you what's exploitable.

## Usage

```bash
# Preview what would happen (no pod deployed)
oc mango -n production --active-recon --dry-run

# Run active recon
oc mango -n production --active-recon -o report --format all

# With operator — probes across all operator namespaces
oc mango --operator cluster-monitoring-operator --active-recon

# Custom recon image
oc mango -n production --active-recon --recon-image nicolaka/netshoot:latest

# Longer timeout for slow clusters
oc mango -n production --active-recon --recon-timeout 300
```

## How It Works

Active recon runs in two phases:

### Phase 1: Network Recon (Recon Pod)
1. **Deploy** — creates an ephemeral pod via `oc run` with strict resource limits (100m CPU, 128Mi memory)
2. **Wait** — `oc wait --for=condition=Ready` until pod is running
3. **Network checks** — runs checks 1-8 from inside the recon pod (metadata probing, egress testing, cross-namespace access, TLS validation, port scanning)
4. **Cleanup** — deletes the pod in a `finally` block

### Phase 2: Target Pod Privesc (Exec into Targets)
1. **Discover** — finds running pods in the target namespace (or operator's namespaces)
2. **Test access** — tries `echo recon-ok` via `oc exec` into each target pod
3. **Privesc checks** — runs checks 12-26 inside each accessible target pod (SUID binaries, capabilities, writable paths, escape vectors, listening ports via `ss`, SELinux, seccomp)
4. **Graceful fallback** — pods that can't be exec'd into (distroless, RBAC denied) are logged and skipped

This means privesc findings reference the **actual target pods** (e.g., `vuln-operator/vuln-operator-5d6dcc8bf9-l8zpd`), not the recon pod. Findings from inside a privileged operator pod are far more valuable than findings from a restricted recon pod.

## Checks Performed (26 total: 8 network + 15 privesc/runtime + 3 operator-specific)

### 1. Cloud Metadata Service

```bash
curl -s -m 3 http://169.254.169.254/latest/meta-data/
```

Tests if the cloud provider metadata endpoint is reachable. If accessible, an attacker can steal IAM role credentials, instance identity tokens, and project metadata.

**SARIF Rule:** K8S-SEC-020 (CRITICAL)

### 2. Service Account Token Permissions

```bash
curl -sk https://kubernetes.default.svc/api/v1/namespaces
curl -sk https://kubernetes.default.svc/api/v1/secrets
```

Tests what the pod's mounted SA token can actually access via the Kubernetes API. Compares actual permissions against what RBAC says should be allowed.

**SARIF Rule:** K8S-SEC-023 (HIGH if namespace list works, CRITICAL if secret list works)

### 3. Egress Testing

```bash
curl -s -m 5 https://ifconfig.me
```

Tests if the pod has unrestricted outbound internet access. If so, an attacker can exfiltrate data to an external server.

**SARIF Rule:** K8S-SEC-027 (MEDIUM)

### 4. Kubelet API Probing

```bash
curl -sk https://NODE-IP:10250/pods     # read-write kubelet API
curl -s http://NODE-IP:10255/pods       # read-only kubelet API
```

Tests if the kubelet API is reachable from within the pod. Access to port 10250 allows listing and exec-ing into any pod on the node.

**SARIF Rule:** K8S-SEC-026 (CRITICAL for 10250, HIGH for 10255)

### 5. Cross-Namespace Service Access

```bash
curl -s -m 2 http://SERVICE.OTHER-NS.svc.cluster.local:PORT
```

Tests network segmentation by attempting to reach services in other namespaces. Identifies where NetworkPolicies are not enforcing isolation.

**SARIF Rule:** K8S-SEC-024 (MEDIUM)

### 6. Internal TLS Validation

```bash
echo | openssl s_client -connect SERVICE-IP:443 2>&1
```

Checks certificate validity, expiry, and cipher strength on internal HTTPS services.

**SARIF Rule:** K8S-SEC-021 (HIGH for expired/invalid certs)

### 7. Plaintext Service Detection

```bash
curl -s -m 2 http://SERVICE-IP:8080
```

Identifies internal services accepting unencrypted HTTP on common ports (80, 8080, 8000, 3000, 5000).

**SARIF Rule:** K8S-SEC-025 (MEDIUM)

### 8. Undeclared Open Port Scan

```bash
nmap -sT --top-ports 1000 --open POD-IP -oG -
```

Scans pod IPs for open ports and compares against both declared `containerPorts` in the pod spec and service `targetPorts`. Flags any listening port not accounted for in any Kubernetes resource.

The scan scope is configurable via `--port-scan`:

| Value | Ports Scanned | Timeout | Use Case |
|-------|--------------|---------|----------|
| `top1000` (default) | nmap top 1000 | 30s/pod | Fast, catches 99% of real services |
| `full` | All 65535 | 120s/pod | Thorough engagement when you have time |
| `none` | Skipped | 0 | When port scanning isn't needed |

```bash
# Default (top 1000 ports)
oc mango -n production --active-recon

# Full port scan
oc mango -n production --active-recon --port-scan full

# Skip port scanning
oc mango -n production --active-recon --port-scan none
```

**Requires nmap** in the recon image (the default `alpine/curl` does not have it; use `nicolaka/netshoot` or the project's `Containerfile.recon`).

### 12. SUID/SGID Binary Scan

```bash
find / -perm -4000 -type f 2>/dev/null | head -20
```

Scans for binaries with the SUID bit set that could enable privilege escalation. Flags known-exploitable binaries (find, vim, python, bash, env, awk, etc) that appear in GTFOBins.

**SARIF Rule:** K8S-SEC-060 (HIGH)

### 13. Effective Capabilities

```bash
grep CapEff /proc/self/status
```

Reads the container's effective Linux capabilities from /proc and decodes the bitmask. Flags escape capabilities (SYS_ADMIN, SYS_PTRACE, SYS_MODULE) as CRITICAL and network/privesc capabilities (NET_RAW, SETUID, DAC_OVERRIDE) as HIGH.

**SARIF Rule:** K8S-SEC-061 (CRITICAL for escape caps, HIGH for others)

### 14. File Capabilities (getcap)

```bash
getcap -r / 2>/dev/null
```

Scans for binaries with file-level capabilities set via `setcap`. These capabilities are granted when the binary executes, **regardless of the container's effective capability set** (CapEff). A binary with `cap_setuid+ep` can escalate to root even in a container with minimal runtime capabilities. This is a separate privesc vector from check 13 (CapEff) and often invisible to static config scanners.

Flags `cap_setuid` and `cap_sys_admin` as CRITICAL (direct root escalation). Other dangerous caps (`cap_net_raw`, `cap_dac_override`, `cap_chown`) flagged as IMPORTANT.

**SARIF Rule:** K8S-SEC-101 (CRITICAL for setuid/sys_admin, IMPORTANT for others)

### 15. Credential Hunting

Scans the container filesystem for credential files, cloud configs, private keys, application configs, shell history, and Git repositories.

| Category | Files Checked | Severity |
|----------|--------------|----------|
| Cloud credentials | `~/.aws/credentials`, `~/.azure/`, `~/.config/gcloud/` | Critical (K8S-SEC-102) |
| Private keys | `id_rsa`, `id_ed25519`, `*.pem`, `*.key` | Critical (K8S-SEC-103) |
| App config | `.env`, `application.yml`, `appsettings.json`, `wp-config.php` | Important (K8S-SEC-104) |
| Shell history | `.bash_history`, `.zsh_history` with credential patterns | Important (K8S-SEC-105) |
| Git repos | `.git/config` remote URLs with embedded credentials | Critical/Important (K8S-SEC-106) |
| Database creds | `.pgpass`, `.my.cnf`, `.mongorc.js` | Important (K8S-SEC-107) |

Credential values are stored internally in the evidence collector for agentic exploitation chains but **never appear in report output**. Reports show location and type only.

### 16. Writable Sensitive Paths

```bash
# Auth files (CRITICAL — add root user without password)
test -w /etc/passwd && echo "WRITABLE:/etc/passwd"

# Persistence dirs (HIGH — cron jobs, SSH keys, sudoers)
test -w /etc/cron.d && echo "WRITABLE:/etc/cron.d"
```

Checks writable auth files (`/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/sudoers`) as CRITICAL — an attacker can add a root user. Also checks persistence directories (cron.d, sudoers.d, .ssh, systemd) as HIGH.

**SARIF Rule:** K8S-SEC-062 (CRITICAL for auth files, HIGH for persistence dirs)

### 15. Container Escape Vectors

```bash
# Core pattern — execute commands as root on segfault
test -w /proc/sys/kernel/core_pattern

# Cgroup release_agent — classic Felix Wilhelm container escape
test -w /sys/fs/cgroup/*/release_agent

# LD_PRELOAD injection — every new process loads attacker library
test -w /etc/ld.so.preload

# Kernel panic trigger
test -w /proc/sysrq-trigger

# Host block devices — read/write entire host disk
ls /dev/sda* /dev/vda* /dev/nvme*

# Debug filesystems — kernel debugging access
mount | grep -E 'debugfs|tracefs'

# Kernel addresses — KASLR bypass
dmesg | head -1
```

Checks for classic container escape and privilege escalation vectors. Each sub-check targets a specific technique used in real-world container breakouts.

**SARIF Rule:** K8S-SEC-062 (CRITICAL for escape vectors), K8S-SEC-063 (CRITICAL for block devices)

### 16. Container Runtime Sockets

```bash
ls /var/run/docker.sock /var/run/crio/crio.sock /run/containerd/containerd.sock
```

Checks if container runtime sockets are accessible. A mounted runtime socket enables instant container escape and full node compromise.

**SARIF Rule:** K8S-SEC-063 (CRITICAL)

### 17. Kernel Version

```bash
uname -r
```

Reports the kernel version for manual CVE lookup. Future: dynamic correlation via OSV.dev API for known container escape CVEs (Dirty Pipe, runc, CRI-O).

**SARIF Rule:** INFO (reported for reference)

### 18. Credential Exposure

```bash
env | grep -iE 'pass|key|token|secret|cred' | wc -l
```

Counts credential-related environment variables visible from inside the container. Complements the static log scanning by checking what's actually accessible at runtime.

### 19. SELinux Context

```bash
cat /proc/self/attr/current
```

Reads the container's SELinux label. `spc_t` (super privileged container) means full host access with no SELinux confinement. `container_t` is the restricted default. OpenShift-specific — vanilla Kubernetes typically doesn't use SELinux.

### 20. Seccomp Profile

```bash
grep Seccomp /proc/self/status
```

Checks if a seccomp filter is active. Mode 0 = disabled (all syscalls available), mode 2 = filter active. Disabled seccomp combined with dangerous capabilities significantly increases escape risk.

### 21. AppArmor Profile (vanilla K8s only)

```bash
cat /proc/self/attr/apparmor/current
```

Only runs on vanilla Kubernetes (skipped on OpenShift where SELinux is used). Checks if the AppArmor profile is `unconfined` — meaning no mandatory access control enforcement. OpenShift uses SELinux instead (check 19).

**SARIF Rule:** HIGH (when unconfined)

### 22. Writable Bind Mounts Without nosuid

```bash
mount | grep -v 'nosuid' | grep -E 'rw,' | grep -v 'proc|sys|dev|tmpfs|cgroup'
```

Detects writable host directory mounts that lack the `nosuid` flag. An attacker with root inside the container can plant a SUID binary on the shared mount and execute it from the host to obtain root. This is a common real-world misconfiguration (added to linPEAS in 2025).

**SARIF Rule:** HIGH

### 23. Host Process Visibility

```bash
ls /proc/*/cmdline | wc -l
```

Counts visible processes. If hostPID is enabled, the container sees all host processes (typically 50+). Confirms hostPID at runtime and enables credential harvesting from process environments.

### 24. Host Network Exposure

```bash
cat /proc/net/tcp | wc -l
```

Counts visible TCP connections. High count indicates hostNetwork is active, confirming the container shares the node's network stack for traffic interception.

### 25. SA Token Type

```bash
cat /var/run/secrets/kubernetes.io/serviceaccount/token | head -c 20
```

Identifies whether the mounted SA token is a legacy long-lived token (JWT starting with `eyJ`) or a bound/projected token with audience and expiry restrictions.

### 26. Container Runtime Detection

```bash
cat /proc/1/cgroup | head -3
```

Identifies the container runtime (CRI-O, containerd, Docker) from cgroup paths. OpenShift uses CRI-O — knowing the runtime version enables targeted CVE lookup for container escape vulnerabilities.

### 9. CR Creation Permissions (operator-specific)

```bash
oc auth can-i create <CRD-resource> --as=system:serviceaccount:NS:SA
```

Tests whether the recon pod's service account (or other discovered SAs) can create custom resources for operator-owned CRDs. If a
non-privileged SA can create CRs that the operator reconciles into privileged workloads, this is a privilege escalation vector.

**SARIF Rule:** K8S-SEC-045 (HIGH if create allowed on exploitable CRD)

### 10. Operator Config Writability (operator-specific)

```bash
oc auth can-i update configmaps -n <operator-ns> --as=system:serviceaccount:NS:SA
```

Tests whether non-operator service accounts can modify ConfigMaps or Secrets that the operator watches. Writable operator configuration
enables behavior manipulation without direct operator access.

**SARIF Rule:** K8S-SEC-046 (HIGH)

### 11. Operator Pod Exec (operator-specific)

```bash
oc auth can-i create pods/exec -n <operator-ns> --as=system:serviceaccount:NS:SA
```

Tests whether non-operator service accounts can exec into the operator pod itself. Direct exec access to an operator pod with a
high-privilege SA grants immediate access to the operator's credentials and cluster-wide permissions.

**SARIF Rule:** K8S-SEC-048 (CRITICAL)

## Safety Controls

- **Never runs by default** — requires explicit `--active-recon`
- **`--dry-run`** — preview pod spec and check list without deploying
- **Auto-cleanup** — pod deleted in `finally` block + `activeDeadlineSeconds` timeout
- **No exploitation** — only TCP connect, DNS, TLS, and HTTP probes
- **Resource limits** — 100m CPU, 128Mi memory
- **Audit trail** — pod creation logged in cluster audit logs
- **Unique names** — `recon-XXXXX` random name prevents conflicts

## Recon Pod Image

The `--recon-image` flag controls which container image is used:

| Image | Tools available | Size | Use case |
|-------|----------------|------|----------|
| `alpine/curl:latest` (default) | curl, sh | ~5MB | Basic probes (metadata, egress, SA token) |
| `nicolaka/netshoot:latest` | curl, nmap, openssl, dig, tcpdump | ~300MB | Full probe suite including port scanning |
| Custom (`Containerfile.recon`) | curl, nmap, openssl, bind-tools, jq | ~30MB | Optimized for this tool |

Build the custom image:
```bash
podman build -f Containerfile.recon -t mango:latest .
```

## Example Results

```
🎯 Deploying active recon pod 'recon-86705' in namespace 'default'...
   [1/8] Probing cloud metadata service...
   [2/8] Testing service account token permissions...
   [3/8] Testing egress (internet access)...
   [4/8] Probing kubelet API on nodes...
   [5/8] Testing cross-namespace access (3 services)...
   [6/8] Checking TLS on local services (4 services)...
   [7/8] Checking for plaintext services...
   [8/8] Scanning for undeclared open ports (12 pods)...
   [9/11] Discovering services via DNS enumeration...

   [12/17] Scanning for SUID/SGID binaries...
   [13/17] Checking effective capabilities...
   [14/17] Checking writable sensitive paths...
   [15/17] Checking for container runtime sockets...
   [16/17] Checking kernel version...
   [17/17] Scanning for exposed credentials...

   🧹 Cleaning up recon pod 'recon-86705'...
   ✅ Recon pod deleted

Findings:
  MEDIUM  K8S-SEC-027  Unrestricted egress - Pod can reach internet
  INFO    K8S-SEC-060  2 SUID binaries found (none known-exploitable)
  HIGH    K8S-SEC-061  Dangerous effective capabilities: CAP_NET_RAW, CAP_SETUID
  INFO               Kernel version 6.19.14-200.fc43.x86_64
  HIGH               3 credential-related environment variables exposed
```
