# Active Reconnaissance

Deploys an ephemeral pod inside the cluster to test what an attacker can actually do from within the network. This is the attacker's perspective — config-based scanning tells you what's misconfigured, active recon tells you what's exploitable.

## Usage

```bash
# Preview what would happen (no pod deployed)
oc recon -n production --active-recon --dry-run

# Run active recon
oc recon -n production --active-recon -o report --format all

# With operator — probes across all operator namespaces
oc recon --operator cluster-monitoring-operator --active-recon

# Custom recon image
oc recon -n production --active-recon --recon-image nicolaka/netshoot:latest

# Longer timeout for slow clusters
oc recon -n production --active-recon --recon-timeout 300
```

## How It Works

1. **Deploy** — creates a pod via `oc run` with strict resource limits (100m CPU, 128Mi memory), `activeDeadlineSeconds` for automatic cleanup
2. **Wait** — `oc wait --for=condition=Ready` until pod is running
3. **Exec** — runs each check as a separate `oc exec` command, capturing stdout
4. **Cleanup** — deletes the pod in a `finally` block so it's always removed, even on errors

## Checks Performed (11 total: 8 baseline + 3 operator-specific)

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
oc recon -n production --active-recon

# Full port scan
oc recon -n production --active-recon --port-scan full

# Skip port scanning
oc recon -n production --active-recon --port-scan none
```

**Requires nmap** in the recon image (the default `alpine/curl` does not have it; use `nicolaka/netshoot` or the project's `Containerfile.recon`).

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
podman build -f Containerfile.recon -t kubectl-recon:latest .
```

## Example Results

```
🎯 Deploying active recon pod 'recon-86705' in namespace 'default'...
   [1/11] Probing cloud metadata service...
   [2/11] Testing service account token permissions...
   [3/11] Testing egress (internet access)...
   [4/11] Probing kubelet API on nodes...
   [5/11] Testing cross-namespace access (3 services)...
   [6/11] Checking TLS on local services (4 services)...
   [7/11] Checking for plaintext services...
   [8/11] Scanning for undeclared open ports (12 pods)...
   [9/11] Testing CR creation permissions on operator CRDs...
   [10/11] Testing operator config writability...
   [11/11] Testing operator pod exec access...
   🧹 Cleaning up recon pod 'recon-86705'...
   ✅ Recon pod deleted

Findings:
  MEDIUM  K8S-SEC-027  Unrestricted egress - Pod can reach internet (IP: 34.196.240.194)
  MEDIUM  K8S-SEC-024  Cross-namespace access to default/kubernetes:443 reachable (HTTP 400)
```
