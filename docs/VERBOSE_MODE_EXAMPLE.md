# Verbose Mode: Enhanced Offline Reporting

The `--verbose` flag enhances offline mode (`--offline-only`) with detailed explanations, attack scenarios, and remediation guidance.

## Usage

```bash
# Basic offline scan (just findings)
kubectl recon -n production --scan-pods --offline-only

# Enhanced with verbose mode
kubectl recon -n production --scan-pods --offline-only --verbose

# Save to file
kubectl recon -n production --scan-pods --offline-only --verbose -o report.md

# Complete output (no truncation) - for large clusters
kubectl recon -n production --scan-pods --offline-only --verbose --full-output -o complete-report.md
```

**Note:** By default, output is truncated (20 findings per severity level) for readability. Use `--full-output` to see all findings. [Learn more →](OUTPUT_TRUNCATION.md)

## Comparison

### Without --verbose (Standard Offline Mode)

```
--- OFFLINE POD SECURITY SCAN ---
Scanned 15 of 15 pods. Found 42 potential security issues:

### CRITICAL (3 issues)
🚨 production/monitoring[prometheus]: PRIVILEGED container - Has full access to host devices and can break container isolation
🚨 production/monitoring[prometheus]: Mounts SENSITIVE host path '/var/run/docker.sock' - Can access/modify critical host files
🚨 production/api-gateway[nginx]: Uses HOST NETWORK - Pod can access host's network stack and sniff traffic

### HIGH (8 issues)
⚠️  production/api[api-server]: Running as ROOT (UID 0) - Compromise could lead to container escape
⚠️  production/api[api-server]: Privilege escalation ALLOWED - Process can gain more privileges than parent
⚠️  production/worker[worker]: Using ':latest' or untagged image 'myapp:latest' - Unpredictable and irreproducible deployments
...

--- CHECKS PERFORMED ---
✓ Privileged containers and host namespace access
✓ Running as root (UID 0) and privilege escalation
✓ Linux capabilities (dangerous capabilities added)
...
```

### With --verbose (Enhanced Mode)

```
--- OFFLINE POD SECURITY SCAN ---
Scanned 15 of 15 pods. Found 42 potential security issues:

### CRITICAL (3 issues)

🚨 production/monitoring[prometheus]: PRIVILEGED container - Has full access to host devices and can break container isolation
  ℹ️  Why this matters: Privileged containers have access to all host devices and can bypass security controls
  💥 Potential impact: Container escape, host compromise, access to all node resources
  🎯 Attack technique: Use --privileged access to load kernel modules, access raw disks, or escape to host
  ✅ Quick fix: Remove privileged: true. Use capabilities instead of full privileged access

🚨 production/monitoring[prometheus]: Mounts SENSITIVE host path '/var/run/docker.sock' - Can access/modify critical host files
  ℹ️  Why this matters: Docker socket allows full control of container runtime
  💥 Potential impact: Spawn new privileged containers, escape to host
  🎯 Attack technique: docker run --privileged --pid=host to escape container
  ✅ Quick fix: Never mount container runtime socket. Use Kubernetes API instead

🚨 production/api-gateway[nginx]: Uses HOST NETWORK - Pod can access host's network stack and sniff traffic
  ℹ️  Why this matters: Pod shares host's network namespace and can bind to any port
  💥 Potential impact: Network sniffing, access to host services, bypass network policies
  🎯 Attack technique: Scan localhost for services, access kubelet API on port 10250, sniff traffic
  ✅ Quick fix: Remove hostNetwork: true. Use Service type LoadBalancer or Ingress instead

### HIGH (8 issues)

⚠️  production/api[api-server]: Running as ROOT (UID 0) - Compromise could lead to container escape
  ℹ️  Why this matters: Container runs as root (UID 0), increasing impact of compromise
  💥 Potential impact: Easier privilege escalation, more capabilities by default
  🎯 Attack technique: Exploit CVE in application, gain root shell, attempt container escape
  ✅ Quick fix: Set runAsUser to non-zero value (e.g., 10000). Use runAsNonRoot: true

⚠️  production/api[api-server]: Privilege escalation ALLOWED - Process can gain more privileges than parent
  ℹ️  Why this matters: Process can gain more privileges than parent
  💥 Potential impact: Privilege escalation via setuid binaries
  🎯 Attack technique: Use setuid binaries to escalate from normal user to root
  ✅ Quick fix: Set allowPrivilegeEscalation: false explicitly

...

--- DETAILED FINDING EXPLANATIONS ---

### CRITICAL Severity Issues

🚨 production/monitoring[prometheus]: PRIVILEGED container - Has full access to host devices and can break container isolation
  ℹ️  Why this matters: Privileged containers have access to all host devices and can bypass security controls
  💥 Potential impact: Container escape, host compromise, access to all node resources
  🎯 Attack technique: Use --privileged access to load kernel modules, access raw disks, or escape to host
  ✅ Quick fix: Remove privileged: true. Use capabilities instead of full privileged access

...

--- IMMEDIATE REMEDIATION CHECKLIST ---

🚨 URGENT: 3 CRITICAL issues found

Priority 1 (This Week):
  [ ] Remove all privileged: true containers
  [ ] Unmount container runtime sockets (/var/run/docker.sock)
  [ ] Remove hostNetwork, hostPID, hostIPC usage
  [ ] Unmount sensitive host paths (/, /etc, /var, /proc, /sys)

⚠️  IMPORTANT: 8 HIGH severity issues found

Priority 2 (This Month):
  [ ] Set runAsNonRoot: true on all pods
  [ ] Set allowPrivilegeEscalation: false
  [ ] Drop all capabilities, add only required ones
  [ ] Pin all images by digest (not :latest)

Long-term improvements:
  [ ] Implement Pod Security Standards (restricted profile)
  [ ] Add resource limits to all containers
  [ ] Enable readOnlyRootFilesystem where possible
  [ ] Deploy admission controller (OPA/Gatekeeper)
  [ ] Add security profiles (seccomp, AppArmor)
```

## What --verbose Adds

### 1. Detailed Explanations

For each CRITICAL and HIGH finding:
- **Why this matters**: Technical explanation of the vulnerability
- **Potential impact**: What an attacker can achieve
- **Attack technique**: Specific exploitation method
- **Quick fix**: Immediate remediation action

### 2. Remediation Checklist

Organized by priority:
- **Priority 1 (This Week)**: CRITICAL issues requiring immediate action
- **Priority 2 (This Month)**: HIGH severity issues
- **Long-term improvements**: Defense-in-depth enhancements

### 3. Actionable Guidance

Instead of just identifying issues, verbose mode provides:
- Specific YAML fixes
- Security best practices
- Defensive strategies

## When to Use Verbose Mode

### ✅ Use --verbose when:

- **Learning security**: Understand WHY issues matter
- **Training team**: Educate developers on Kubernetes security
- **Comprehensive reports**: Need detailed documentation
- **Remediation planning**: Building fix roadmap
- **Compliance**: Need to show understanding of issues

### ❌ Skip --verbose when:

- **Quick checks**: Just need to know what's wrong
- **CI/CD pipeline**: Keep output concise
- **You're experienced**: Already know the implications
- **Monitoring**: Automated daily scans

## Combining with Other Features

### Verbose + Log Scanning

```bash
kubectl recon -n prod --scan-pods --scan-logs --offline-only --verbose
```

Gets you:
- Detailed pod security findings
- Log pattern matches
- Event warnings
- Full remediation guidance

### Verbose + Multiple Namespaces

```bash
#!/bin/bash
for ns in prod staging dev; do
  kubectl recon -n $ns --scan-pods --offline-only --verbose -o "${ns}-report.md"
done
```

Generate detailed reports for each environment.

### Verbose + Recon Mode (Doesn't Apply)

Note: `--verbose` only works with `--offline-only`, not with `--recon`:

```bash
# This works
kubectl recon -n prod --scan-pods --offline-only --verbose

# This does NOT use verbose (recon has its own detailed format)
kubectl recon -n prod --recon --verbose  # --verbose is ignored
```

## Example Remediation Workflow

Based on verbose output:

### 1. Read the Report

```bash
kubectl recon -n production --scan-pods --offline-only --verbose -o report.md
cat report.md
```

### 2. Prioritize by Checklist

Focus on "Priority 1" items first (CRITICAL issues).

### 3. Apply Fixes

Use the "Quick fix" guidance from verbose output:

```yaml
# Before (from report)
securityContext:
  privileged: true

# After (from "Quick fix" guidance)
securityContext:
  privileged: false
  runAsNonRoot: true
  runAsUser: 10000
  capabilities:
    drop:
    - ALL
```

### 4. Verify

```bash
# Re-scan to confirm fixes
kubectl recon -n production --scan-pods --offline-only --verbose
```

### 5. Track Progress

```bash
# Compare before/after
diff report-before.md report-after.md
```

## Performance Impact

Verbose mode has **minimal performance impact**:

| Mode | Time (15 pods) | Output Size |
|------|----------------|-------------|
| Standard offline | 5 seconds | ~2 KB |
| Verbose offline | 5 seconds | ~15 KB |

The extra time is negligible - just formatting additional text.

## Integration Examples

### Git Commit Hook

```bash
#!/bin/bash
# .git/hooks/pre-commit

echo "Running security scan..."
kubectl recon -n staging --scan-pods --offline-only --verbose -o scan.txt

if grep -q "🚨 URGENT" scan.txt; then
    echo "❌ CRITICAL security issues found! Review scan.txt"
    cat scan.txt
    exit 1
fi

echo "✅ Security scan passed"
rm scan.txt
```

### Weekly Report Email

```bash
#!/bin/bash
# weekly-security-report.sh

DATE=$(date +%Y-%m-%d)
REPORT="security-report-${DATE}.md"

kubectl recon -n production --scan-pods --offline-only --verbose -o "$REPORT"

# Email the report
mail -s "Weekly Security Report - $DATE" \
     -a "$REPORT" \
     security-team@company.com < "$REPORT"
```

### Slack Notification

```bash
#!/bin/bash
# Scan and send critical findings to Slack

kubectl recon -n prod --scan-pods --offline-only --verbose -o scan.txt

CRITICAL_COUNT=$(grep -c "🚨 URGENT" scan.txt)

if [ "$CRITICAL_COUNT" -gt 0 ]; then
    curl -X POST -H 'Content-type: application/json' \
        --data "{\"text\":\"⚠️ $CRITICAL_COUNT CRITICAL security issues found in production!\"}" \
        $SLACK_WEBHOOK_URL
fi
```

## Tips

### 1. Save Reports for Tracking

```bash
# Create timestamped reports
DATE=$(date +%Y%m%d-%H%M%S)
kubectl recon -n prod --scan-pods --offline-only --verbose -o "reports/scan-${DATE}.md"
```

### 2. Use Grep to Extract Specific Info

```bash
# Get only CRITICAL issues
kubectl recon -n prod --scan-pods --offline-only --verbose | grep -A 5 "🚨"

# Get checklist only
kubectl recon -n prod --scan-pods --offline-only --verbose | grep -A 20 "REMEDIATION CHECKLIST"
```

### 3. Combine with Watch

```bash
# Continuous monitoring (not recommended for production)
watch -n 300 'kubectl recon -n dev --scan-pods --offline-only --verbose'
```

## FAQ

**Q: Does --verbose require an API key?**
A: No, it works with --offline-only which is completely free.

**Q: Can I use --verbose with --pods-only (AI mode)?**
A: No, --verbose only enhances --offline-only mode.

**Q: How much detail does --verbose add?**
A: For each CRITICAL/HIGH finding: 4 lines of explanation + remediation checklist.

**Q: Does it slow down the scan?**
A: No, negligible impact (same ~5 seconds for 15 pods).

**Q: Can I customize the explanations?**
A: Not currently, but you can edit the `FINDING_EXPLANATIONS` dict in the code.

**Q: Does it work with --recon mode?**
A: No, recon mode has its own detailed format. --verbose only applies to --offline-only.

## Related Documentation

- [Offline-Only Mode](README.md#offline-only-mode-no-api-key-required-)
- [Pod Security Scanning](POD_SECURITY_SCAN.md)
- [Recon Mode](RECON_MODE.md)
