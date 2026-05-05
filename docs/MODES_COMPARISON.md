# kubectl-recon: Mode Comparison Guide

## TL;DR - Which Mode Should I Use?

```
Need AI insights on pod security? → --pods-only
Just quick checks, no AI? → --offline-only
Full compliance audit? → Full mode (default with scans)
CI/CD pipeline? → --offline-only
```

## Three Modes Explained

### 1. 🎯 Pods-Only Mode (Recommended for Pod Security)

**Command:**
```bash
kubectl recon -n my-namespace --pods-only
```

**What it does:**
- Scans all pods for 40+ security issues
- Sends findings to Gemini AI
- Gets back AI-enhanced report with attack scenarios
- **Skips** full resource gathering (RBAC, network policies, etc.)

**When to use:**
- Weekly pod security reviews
- Container hardening assessments
- Post-deployment validation
- When you want AI insights but faster than full audit

**What you get:**
- ✅ All pod security checks (privileged, capabilities, root, etc.)
- ✅ AI explains **HOW** vulnerabilities can be exploited
- ✅ Step-by-step attack scenarios
- ✅ Complete remediation YAML examples
- ✅ Defense-in-depth recommendations
- ✅ Prioritized by actual attack vector severity

**Performance:**
- ⚡ 30-60 seconds for 15 pods
- 💰 ~$0.02 API cost (approximate)
- 🚀 3-5x faster than full audit

**Example output:**
```markdown
## Critical Attack Vectors

### 🚨 Privileged Container + Docker Socket = Guaranteed Host Escape

**Attack Path:**
1. Attacker compromises Prometheus container
2. Uses Docker socket to spawn privileged container
3. Escapes to host system with root access
4. Pivots to other nodes

**Remediation:**
[Complete secure YAML configuration]
```

[See full example →](PODS_ONLY_EXAMPLE.md)

---

### 2. ⚡ Offline-Only Mode (Fastest, No API Key)

**Command:**
```bash
kubectl recon -n my-namespace --scan-pods --offline-only
```

**What it does:**
- Scans pods and/or logs locally
- **Does NOT** send data to AI
- Prints raw findings
- **No API key required**

**When to use:**
- Daily security checks
- CI/CD pipelines
- Air-gapped environments
- When API key is unavailable
- Quick validation before deploying

**What you get:**
- ✅ All pod security checks
- ✅ Log pattern matching (secrets, keys)
- ✅ Event summaries
- ❌ No AI analysis
- ❌ No attack scenarios
- ❌ Basic remediation only

**Performance:**
- ⚡⚡⚡ 5-10 seconds
- 💰 $0.00 (free)
- 🔒 100% private (data never leaves cluster)

**Example output:**
```
--- OFFLINE POD SECURITY SCAN ---
Scanned 15 pods. Found 42 issues:

### CRITICAL (3 issues)
🚨 production/monitoring[prometheus]: PRIVILEGED container
🚨 production/api-gateway[nginx]: Uses HOST NETWORK
🚨 production/admin[admin]: Mounts SENSITIVE host path

### HIGH (8 issues)
⚠️  production/api[api]: Running as ROOT (UID 0)
...
```

---

### 3. 🔍 Full Audit Mode (Most Comprehensive)

**Command:**
```bash
kubectl recon -n my-namespace --scan-logs --scan-pods
```

**What it does:**
- Runs all offline scans (pods, logs, events)
- Gathers ALL cluster resources (RBAC, network policies, secrets, etc.)
- Sends everything to Gemini AI
- Gets comprehensive security analysis

**When to use:**
- Monthly/quarterly compliance audits
- Full security assessments
- RBAC review needed
- Network policy analysis
- Complete cluster security posture

**What you get:**
- ✅ Everything from pods-only mode
- ✅ RBAC analysis (excessive permissions)
- ✅ Network policy gaps
- ✅ Secrets management review
- ✅ Service exposure analysis
- ✅ CRD and webhook review
- ✅ Complete attack surface mapping

**Performance:**
- 🐢 2-5 minutes (depends on cluster size)
- 💰 $0.10-0.50 API cost (approximate)
- 📊 Most comprehensive results

**Example output:**
```markdown
# Executive Summary
The production namespace exhibits 3 CRITICAL issues...

## Reconnaissance Summary
**Exposed Services:**
- LoadBalancer: api-gateway (54.123.45.67:443)

**Attack Surface:**
- 3 privileged containers
- 2 ClusterRoleBindings with cluster-admin

## RBAC Analysis
### Excessive Permissions in ClusterRole 'developer'
[Detailed RBAC findings]

## Network Policy Gaps
[Network segmentation analysis]

## Pod Security Issues
[Same as pods-only mode]
```

---

## Side-by-Side Comparison

| Feature | --pods-only | --offline-only | Full Audit |
|---------|-------------|----------------|------------|
| **Speed** | ⚡⚡ Fast (30-60s) | ⚡⚡⚡ Fastest (5-10s) | 🐢 Slow (2-5min) |
| **Cost** | 💰 $ (~$0.02) | 💰 Free | 💰 $$$ (~$0.10-0.50) |
| **API Key** | ✅ Required | ❌ Not needed | ✅ Required |
| **Privacy** | ⚠️ Pods sent to API | 🔒 100% local | ⚠️ All data sent |
| **Pod Security** | ✅ Yes + AI | ✅ Yes (raw) | ✅ Yes + AI |
| **Attack Scenarios** | ✅ Yes | ❌ No | ✅ Yes |
| **Remediation** | ✅ Complete YAML | ℹ️ Basic | ✅ Complete YAML |
| **RBAC Analysis** | ❌ No | ❌ No | ✅ Yes |
| **Network Policies** | ❌ No | ❌ No | ✅ Yes |
| **Secrets Review** | ❌ No | ❌ No | ✅ Yes |
| **Log Scanning** | ❌ No* | ✅ Yes | ✅ Yes |
| **Best For** | Pod security audits | Daily checks, CI/CD | Compliance audits |

*You can combine with `--scan-logs` in pods-only mode, but it won't be AI-analyzed

---

## Decision Flow Chart

```
Start
  |
  ├─ Do you have a Gemini API key?
  |    ├─ NO → Use --offline-only
  |    └─ YES → Continue
  |
  ├─ What's your primary concern?
  |    ├─ Pod/Container Security → Use --pods-only
  |    ├─ RBAC/Network Policies → Use Full Audit
  |    └─ Quick check → Use --offline-only
  |
  ├─ How fast do you need results?
  |    ├─ <10 seconds → Use --offline-only
  |    ├─ ~1 minute → Use --pods-only
  |    └─ Can wait 5 min → Use Full Audit
  |
  └─ What's your budget?
       ├─ Free → Use --offline-only
       ├─ Low cost → Use --pods-only
       └─ Need comprehensive → Use Full Audit
```

---

## Real-World Usage Patterns

### Development Team
```bash
# Before merge request
kubectl recon -n dev-branch --scan-pods --offline-only

# Before deploying to staging
kubectl recon -n staging --pods-only
```

### Security Team
```bash
# Weekly pod security review
kubectl recon -n production --pods-only -o weekly-pods-$(date +%Y%m%d).md

# Monthly compliance audit
kubectl recon -n production --scan-logs --scan-pods -o monthly-audit-$(date +%Y%m%d).md
```

### SRE Team
```bash
# Daily automated check (cron)
kubectl recon -A --scan-pods --offline-only -o /reports/daily-$(date +%Y%m%d).txt

# Incident investigation
kubectl recon -n compromised-ns --pods-only
```

### CI/CD Pipeline
```bash
# Gate deployment on critical issues
kubectl recon -n $CI_NAMESPACE --scan-pods --offline-only -o scan.txt
if grep -q "🚨" scan.txt; then
  echo "CRITICAL security issues found!"
  exit 1
fi
```

---

## Combining Modes

You **can** combine flags for specific needs:

### Offline Pod + Log Scan
```bash
kubectl recon -n prod --scan-pods --scan-logs --offline-only
# Fast, free, comprehensive offline checks
```

### Pods-Only with Logs (Not Recommended)
```bash
kubectl recon -n prod --pods-only --scan-logs
# AI analyzes pods, logs shown separately (not AI-analyzed)
```

### Full Audit is Always
```bash
kubectl recon -n prod --scan-logs --scan-pods
# Runs everything: offline scans + resource gathering + AI
```

---

## Cost Estimates

Based on approximate Gemini API pricing (check current rates):

| Cluster Size | --offline-only | --pods-only | Full Audit |
|--------------|----------------|-------------|------------|
| Small (5-10 pods) | $0.00 | ~$0.01-0.02 | ~$0.05-0.10 |
| Medium (20-50 pods) | $0.00 | ~$0.02-0.05 | ~$0.10-0.25 |
| Large (100+ pods) | $0.00 | ~$0.05-0.10 | ~$0.25-1.00 |

These are estimates. Actual costs depend on:
- Number of resources
- Complexity of configurations
- Model used (gemini-2.5-pro vs others)
- Token usage

---

## Tips for Choosing

**Use --pods-only if:**
- ✅ You care most about container security
- ✅ You want AI insights without full audit cost
- ✅ You're doing regular (weekly) pod reviews
- ✅ Speed matters but so do insights

**Use --offline-only if:**
- ✅ No API key available
- ✅ In CI/CD pipeline
- ✅ Need immediate results
- ✅ Cost is primary concern
- ✅ Air-gapped environment

**Use Full Audit if:**
- ✅ Doing compliance assessment
- ✅ Need RBAC review
- ✅ Network policy analysis required
- ✅ Complete security posture needed
- ✅ Monthly/quarterly audit cycle

---

## FAQ

**Q: Can I use --pods-only and --offline-only together?**
A: No, they're mutually exclusive. Choose one.

**Q: Does --pods-only analyze RBAC?**
A: No, it only analyzes pods. Use full audit for RBAC.

**Q: Is --pods-only faster than full audit?**
A: Yes, 3-5x faster because it skips resource gathering.

**Q: Which mode is best for CI/CD?**
A: `--offline-only` - fastest, free, no API key needed.

**Q: Which gives the best security insights?**
A: Full audit (most comprehensive) or --pods-only (best for containers).

**Q: Can I save money with --pods-only?**
A: Yes, ~50-80% cheaper than full audit while keeping AI insights.

**Q: What if I only care about secrets in logs?**
A: `kubectl recon -n prod --scan-logs --offline-only`

**Q: I want everything, what do I use?**
A: Full audit: `kubectl recon -A --scan-logs --scan-pods --batch-size 50`
