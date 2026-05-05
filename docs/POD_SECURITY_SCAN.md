# Pod Security Scanning Feature

The `--scan-pods` flag enables comprehensive offline pod security analysis that checks running pods for misconfigurations, vulnerabilities, and security weaknesses.

## Usage

```bash
# Basic pod security scan for a namespace
kubectl recon -n my-namespace --scan-pods

# Combine with log scanning for comprehensive analysis
kubectl recon -n my-namespace --scan-pods --scan-logs

# Full cluster scan with pod security
kubectl recon -A --scan-pods --batch-size 50

# Save detailed report to file
kubectl recon -n my-namespace --scan-pods -o security-report.md
```

## What Gets Checked

### 🚨 CRITICAL Severity Checks

1. **Privileged Containers**
   - Detects containers running with `privileged: true`
   - Impact: Full access to host devices, can break container isolation

2. **Host Network Access**
   - Flags pods using `hostNetwork: true`
   - Impact: Can access host's network stack and sniff traffic

3. **Host PID Namespace**
   - Detects `hostPID: true`
   - Impact: Can see and kill processes on the host

4. **Dangerous Linux Capabilities**
   - Checks for added capabilities: `SYS_ADMIN`, `SYS_MODULE`, `SYS_RAWIO`, `SYS_PTRACE`, `SYS_BOOT`, `NET_ADMIN`, `DAC_OVERRIDE`, `DAC_READ_SEARCH`, `SETUID`, `SETGID`
   - Impact: Grants excessive privileges that can lead to container escape

5. **Sensitive Host Path Mounts**
   - Detects mounts of: `/`, `/etc`, `/var/run/docker.sock`, `/var/run/crio/crio.sock`, `/var/lib/kubelet`, `/var/lib/docker`, `/proc`, `/sys`, `/dev`, `/host`
   - Impact: Can access/modify critical host files

### ⚠️ HIGH Severity Checks

1. **Running as Root (UID 0)**
   - Detects containers running as `runAsUser: 0`
   - Impact: Compromise could lead to container escape

2. **Privilege Escalation Allowed**
   - Checks for `allowPrivilegeEscalation: true`
   - Impact: Process can gain more privileges than parent

3. **Using :latest Tag**
   - Detects images using `:latest` or untagged images
   - Impact: Unpredictable and irreproducible deployments

4. **Host IPC Namespace**
   - Flags `hostIPC: true`
   - Impact: Can access shared memory on the host

5. **HostPath Mounts (Non-Sensitive)**
   - Detects any other hostPath mounts
   - Impact: Breaks container isolation

6. **Secrets in Environment Variables (Plain Values)**
   - Detects env vars with keywords like "password", "secret", "token", "key", "api" set as plain values
   - Impact: Credentials exposed in container environment

### ⚠️ MEDIUM Severity Checks

1. **No runAsUser Specified**
   - Detects when neither pod nor container sets `runAsUser`
   - Impact: May default to root

2. **allowPrivilegeEscalation Not Set**
   - Warns when not explicitly set to `false`
   - Impact: Defaults to true if running as root

3. **Capabilities Not Dropped**
   - Checks if `drop: ["ALL"]` is missing
   - Best Practice: Drop all capabilities, add only required ones

4. **Image Not Pinned by Digest**
   - Detects images without `@sha256:` digest
   - Impact: Tags can be overwritten

5. **Using Public/Untrusted Registries**
   - Flags images from `docker.io`, `index.docker.io`
   - Best Practice: Use private/trusted registry

6. **No Resource Limits**
   - Detects missing `resources.limits`
   - Impact: Can consume unlimited CPU/memory (DoS risk)

7. **No Memory Limit**
   - Checks for missing `resources.limits.memory`
   - Impact: Can consume all available memory

8. **Secrets Mounted as Env Vars (from secretKeyRef)**
   - Detects secrets mounted via `valueFrom.secretKeyRef`
   - Best Practice: Volume mounts are more secure

9. **Using Default Service Account**
   - Warns when using `default` service account
   - Best Practice: Use dedicated service account with minimal RBAC

10. **EmptyDir Memory Without Size Limit**
    - Detects `emptyDir` with `medium: Memory` but no `sizeLimit`
    - Impact: Can consume all node memory

### ℹ️ LOW Severity Checks

1. **Root Filesystem Not Read-Only**
   - Checks for missing `readOnlyRootFilesystem: true`
   - Best Practice: Reduces attack surface

2. **No CPU Limit**
   - Detects missing `resources.limits.cpu`
   - Impact: Can consume all available CPU

3. **No Resource Requests**
   - Checks for missing `resources.requests`
   - Impact: Scheduler cannot make optimal placement decisions

4. **No Liveness Probe**
   - Detects missing `livenessProbe`
   - Impact: Kubernetes cannot detect and restart unhealthy containers

5. **No Readiness Probe**
   - Detects missing `readinessProbe`
   - Impact: May receive traffic before ready

6. **Service Account Token Auto-Mounted**
   - Warns when `automountServiceAccountToken` is not explicitly `false`
   - Best Practice: Disable if pod doesn't need K8s API access

7. **No AppArmor Profile**
   - Checks for missing AppArmor annotations
   - Best Practice: Consider adding for additional security

8. **No Seccomp Profile**
   - Detects missing `seccompProfile`
   - Best Practice: Use 'RuntimeDefault' or custom profile

### ℹ️ INFO Severity

1. **No SELinux Context**
   - Notes missing `seLinuxOptions`
   - Informational only

## Example Output

```
🔒 Running comprehensive pod security scan...

--- OFFLINE POD SECURITY SCAN ---
Scanned 15 of 15 pods. Found 42 potential security issues:

### CRITICAL (3 issues)
🚨 production/api-gateway[nginx]: PRIVILEGED container - Has full access to host devices and can break container isolation
🚨 production/monitoring[prometheus]: Mounts SENSITIVE host path '/var/run/docker.sock' - Can access/modify critical host files
🚨 production/admin-pod[admin]: Uses HOST NETWORK - Pod can access host's network stack and sniff traffic

### HIGH (8 issues)
⚠️  production/api-gateway[api]: Running as ROOT (UID 0) - Compromise could lead to container escape
⚠️  production/api-gateway[api]: Using ':latest' or untagged image 'myapp:latest' - Unpredictable and irreproducible deployments
⚠️  production/worker[worker]: Privilege escalation ALLOWED - Process can gain more privileges than parent
...

--- CHECKS PERFORMED ---
✓ Privileged containers and host namespace access
✓ Running as root (UID 0) and privilege escalation
✓ Linux capabilities (dangerous capabilities added)
✓ Read-only root filesystem enforcement
✓ Image security (latest tags, digest pinning, registry trust)
✓ Resource limits and requests (CPU/memory)
✓ Liveness and readiness probes
✓ Secrets in environment variables
✓ HostPath mounts and sensitive path access
✓ Service account configuration and token mounting
✓ AppArmor, SELinux, and seccomp profiles

(Note: This offline scan checks pod configurations. Runtime behavior analysis requires additional tools.)
```

## Integration with AI Analysis

When `--scan-pods` is used, the findings are:

1. **Sent to Gemini AI** along with other cluster resources
2. **Prioritized in the report** - AI focuses on CRITICAL and HIGH findings first
3. **Enhanced with context** - AI provides attack scenarios and remediation steps
4. **Grouped intelligently** - Related findings are combined to show overall attack surface

The AI will:
- Explain HOW each vulnerability could be exploited
- Provide specific YAML remediation examples
- Consider the combined risk of multiple findings
- Suggest defense-in-depth strategies

## Performance Considerations

- **Fast**: Checks pod configurations locally, no external API calls
- **Efficient**: Only scans Running/Pending pods
- **Scalable**: Tested with 100+ pods per namespace
- **Batching**: Works with `--batch-size` for large clusters

## Comparison with Other Tools

| Feature | kubectl-recon --scan-pods | kube-bench | kube-hunter | Polaris |
|---------|---------------------------|------------|-------------|---------|
| Pod security checks | ✅ | ❌ | ❌ | ✅ |
| CIS benchmark | ❌ | ✅ | ❌ | ❌ |
| Active scanning | ❌ | ❌ | ✅ | ❌ |
| AI-powered analysis | ✅ | ❌ | ❌ | ❌ |
| Offline operation | ✅ | ✅ | ❌ | ✅ |
| RBAC analysis | ✅ | ✅ | ✅ | ❌ |
| No installation required | ✅ (just Python) | ❌ | ❌ | ❌ |

## Limitations

- **Static analysis only**: Checks configurations, not runtime behavior
- **Running pods only**: Skips completed/failed pods
- **Requires permissions**: Needs `get` and `list` on pods
- **No remediation**: Identifies issues but doesn't auto-fix them

## Best Practices

1. **Run regularly**: Include in CI/CD pipeline
2. **Combine scans**: Use `--scan-pods` + `--scan-logs` together
3. **Save reports**: Always use `-o` to track improvements over time
4. **Fix CRITICAL first**: Address highest severity findings immediately
5. **Namespace isolation**: Use `--no-cluster-scope` when testing with limited permissions

## Troubleshooting

**Q: "Insufficient permissions to list pods"**
A: Your service account needs `get` and `list` permissions on `pods` resource

**Q: "No pods found to scan"**
A: Either no running pods exist, or they're in different namespace. Try `-A` for all namespaces

**Q: "Scan found 0 issues but I know there are problems"**
A: Ensure pods are in Running/Pending state. Stopped pods are skipped.

## Security Note

This tool is designed for **authorized security assessments only**. Only use on clusters you own or have explicit permission to audit.
