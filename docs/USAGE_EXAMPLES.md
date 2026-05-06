# kubectl-recon Usage Examples

## Quick Reference

### Pod Security with AI (Recommended for Pod Audits) 🎯

Fast pod security analysis with AI-enhanced reporting:

```bash
# Basic pod security audit with AI
kubectl recon -n my-namespace --pods-only

# Full cluster pod security
kubectl recon -A --pods-only

# Save detailed report
kubectl recon -n production --pods-only -o pod-security-$(date +%Y%m%d).md

# With namespace-only permissions
kubectl recon -n my-namespace --pods-only --no-cluster-scope
```

**Benefits of pods-only mode:**
- 🤖 **AI-Powered**: Get attack scenarios and remediation guidance
- ⚡ **Fast**: 3-5x faster than full cluster audit (skips resource gathering)
- 🎯 **Focused**: Deep dive into pod security only
- 📊 **Actionable**: Specific YAML configs for hardening
- 💰 **Cost-Effective**: Lower API usage than full audit

**What gets analyzed in pods-only mode:**
- ✅ All 40+ pod security checks
- ✅ AI explains HOW vulnerabilities can be exploited
- ✅ Prioritized by attack vector severity
- ✅ Defense-in-depth recommendations
- ✅ Complete remediation YAML examples

**When to use:**
- Weekly pod security reviews
- Container hardening assessments
- Pre-production security gates
- Post-deployment validation
- Incident response (compromised pods)

---

### Recon Mode (For Penetration Testing) 🎯

Generate reconnaissance reports with testing guidance for junior pentesters:

```bash
# Basic recon for namespace
kubectl recon -n production --recon

# Cluster-wide reconnaissance
kubectl recon -A --recon

# Save detailed recon report
kubectl recon -n production --recon -o pentest-recon.txt
```

**Benefits of recon mode:**
- 🎯 **Attack Surface**: Maps external services and entry points
- 🔍 **Technology Detection**: Identifies databases, web servers, frameworks
- 🛠️ **Ready Commands**: Pre-filled nmap, gobuster, nuclei commands
- 📋 **Testing Workflow**: Step-by-step penetration testing guide
- ⚡ **Fast & Free**: No API key needed

[Detailed recon guide →](RECON_MODE.md)

---

### Offline-Only Scans (No AI, No API Key Required)

Run fast, local security checks without sending data to Gemini AI:

```bash
# Pod security scan only (fastest)
kubectl recon -n my-namespace --scan-pods --offline-only

# Enhanced with detailed explanations
kubectl recon -n my-namespace --scan-pods --offline-only --verbose

# Log scan only
kubectl recon -n my-namespace --scan-logs --offline-only

# Both pod and log scans
kubectl recon -n my-namespace --scan-pods --scan-logs --offline-only

# Save offline scan results to file
kubectl recon -n my-namespace --scan-pods --scan-logs --offline-only --verbose -o report.md

# Scan all namespaces (requires cluster permissions)
kubectl recon -A --scan-pods --offline-only --verbose
```

**Benefits of offline-only mode:**
- ⚡ **Fast**: No API calls, runs in seconds
- 🔒 **Private**: Data never leaves your cluster
- 💰 **Free**: No API key or costs required
- 🎯 **Focused**: See raw findings without AI interpretation

**New in verbose mode:**
- 📖 **Detailed Explanations**: Why each issue matters
- 💥 **Impact Descriptions**: What attackers can achieve
- 🎯 **Attack Techniques**: Specific exploitation methods
- ✅ **Quick Fixes**: Immediate remediation guidance
- 📋 **Remediation Checklist**: Prioritized action items

**What gets checked in offline-only mode:**
- ✅ Pod security configurations (privileged, capabilities, host access, etc.)
- ✅ Pod logs for sensitive patterns (secrets, keys, tokens)
- ✅ Cluster warning events (CrashLoops, failures, etc.)

[Verbose mode examples →](VERBOSE_MODE_EXAMPLE.md)

---

### Full AI-Powered Analysis (Requires API Key)

Send cluster data to Gemini for comprehensive security analysis with attack scenarios and remediation:

```bash
# 🌟 RECOMMENDED: Comprehensive audit with ALL scans
kubectl recon -n my-namespace --comprehensive -o full-audit.md

# Same as above (--comprehensive enables --scan-pods and --scan-logs)
kubectl recon -n my-namespace --scan-logs --scan-pods -o full-audit.md

# Basic resource analysis ONLY (no pod/log scanning)
kubectl recon -n my-namespace -o resources-audit.md

# Full cluster audit (batch mode recommended)
kubectl recon -A --comprehensive --batch-size 50 -o cluster-audit.md

# Custom log patterns
kubectl recon -n my-namespace --comprehensive --log-patterns ./my-patterns.txt
```

**Benefits of AI-powered mode:**
- 🤖 **Intelligent**: AI explains HOW vulnerabilities can be exploited
- 📊 **Contextual**: Groups related findings to show overall attack surface
- 🛠️ **Actionable**: Provides specific YAML remediation examples
- 📈 **Comprehensive**: Analyzes all cluster resources (RBAC, network policies, etc.)

**What gets analyzed depends on flags:**

| Command | Analyzes |
|---------|----------|
| `kubectl recon -n ns` | Kubernetes resources ONLY (RBAC, NetworkPolicies, Services, Secrets) |
| `kubectl recon -n ns --scan-pods` | Resources + Pod Security (40+ checks) |
| `kubectl recon -n ns --scan-logs` | Resources + Log Scanning (credential leaks) |
| `kubectl recon -n ns --comprehensive` ⭐ | Resources + Pod Security + Logs (everything!) |

💡 **Important**: Without `--scan-pods`, you don't get detailed pod security checks. Without `--scan-logs`, you don't get log scanning. Use `--comprehensive` for comprehensive audits!

[Detailed breakdown of what gets analyzed →](WHAT_GETS_ANALYZED.md)

**What's included in Kubernetes resources:**
- ✅ RBAC roles and bindings
- ✅ Network policies
- ✅ Secrets management
- ✅ Service exposure (LoadBalancer, NodePort, Ingress, Routes)
- ✅ CRDs and webhooks
- ✅ Overall configuration hygiene

---

### Limited Permissions Scenarios

Running as non-admin user with namespace-only access:

```bash
# Namespace-only audit (no cluster resources)
kubectl recon -n my-namespace --no-cluster-scope

# Offline scans with limited permissions
kubectl recon -n my-namespace --scan-pods --offline-only --no-cluster-scope

# The script will gracefully handle permission errors and report what it couldn't access
```

---

### Comparison Table

| Mode | API Key Required | Speed | Privacy | Analysis Depth | Cost |
|------|------------------|-------|---------|----------------|------|
| **--pods-only** | ✅ Yes | ⚡⚡ Fast | ⚠️ Pod data sent | Deep pod analysis | $ |
| **--offline-only** | ❌ No | ⚡⚡⚡ Fastest | 🔒 100% Private | Basic findings | Free |
| **Full AI Analysis** | ✅ Yes | 🐢 Slow | ⚠️ All data sent | Comprehensive | $$$ |

---

## Common Workflows

### 1. Quick Daily Check (Developer)
```bash
# Fast offline check before deploying
kubectl recon -n dev --scan-pods --offline-only
```

### 2. Pod Hardening Review (Security Team)
```bash
# AI-powered pod security analysis
kubectl recon -n production --pods-only -o pod-hardening-$(date +%Y%m%d).md

# Review the report and apply remediation
```

### 3. Weekly Security Review (Security Team)
```bash
# Comprehensive analysis with report
kubectl recon -n production --scan-logs --scan-pods -o weekly-audit-$(date +%Y%m%d).md
```

### 3. Pre-Production Gate (CI/CD)
```bash
# Option 1: Text output
kubectl recon -n staging --scan-pods --offline-only -o pod-security.txt
if grep -q "CRITICAL" pod-security.txt; then
  echo "❌ Critical security issues found!"
  exit 1
fi

# Option 2: SARIF output (recommended for GitHub/GitLab/Azure DevOps)
kubectl recon -n staging --comprehensive --offline-only --format sarif -o results.sarif
CRITICAL=$(jq '[.runs[0].results[] | select(.properties.severity=="CRITICAL")] | length' results.sarif)
if [ "$CRITICAL" -gt 0 ]; then
  echo "❌ Found $CRITICAL critical issues!"
  exit 1
fi
```

[Complete SARIF CI/CD integration guide →](SARIF_OUTPUT.md)

### 4. Full Cluster Audit (Compliance)
```bash
# Comprehensive cluster-wide audit
kubectl recon -A \
  --scan-logs \
  --scan-pods \
  --batch-size 50 \
  --concurrency 3 \
  -o compliance-audit-$(date +%Y%m%d).md
```

### 5. Incident Investigation
```bash
# Check for secrets in logs (offline, fast)
kubectl recon -n compromised-namespace --scan-logs --offline-only

# Full investigation with AI analysis
kubectl recon -n compromised-namespace --scan-logs --scan-pods
```

---

## Performance Tips

1. **Use offline-only for frequent checks**: No API costs, instant results
2. **Use batch mode for large clusters**: `--batch-size 50` prevents API timeouts
3. **Adjust concurrency**: `--concurrency 5` for faster parallel processing
4. **Limit log tail**: `--log-tail 20` for faster log scanning
5. **Save reports**: `-o report.md` to track progress over time

---

## Troubleshooting

### "Error: API Key not found"
**Solution**: You're trying to run full AI analysis. Either:
- Set `export GEMINI_API_KEY=your-key-here`
- Create `~/.kubectl-recon.yaml` with `api_key: your-key`
- Use `--offline-only` flag to skip AI analysis

### "Error: --offline-only requires at least one of: --scan-logs, --scan-pods"
**Solution**: Add at least one scan flag:
```bash
kubectl recon -n my-namespace --scan-pods --offline-only
```

### "Insufficient permissions"
**Solution**: Use `--no-cluster-scope` flag:
```bash
kubectl recon -n my-namespace --no-cluster-scope --scan-pods --offline-only
```

### Scans are slow
**Solution**:
- Use `--offline-only` for faster results (no AI)
- Reduce `--log-tail` from 50 to 20 lines
- Reduce `--concurrency` if rate-limited

---

## Integration Examples

### Kubernetes CronJob (Automated Scanning)
```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: security-scanner
spec:
  schedule: "0 2 * * *"  # 2 AM daily
  jobTemplate:
    spec:
      template:
        spec:
          serviceAccountName: security-scanner
          containers:
          - name: scanner
            image: python:3.11
            command:
            - /bin/bash
            - -c
            - |
              pip install -q pyyaml
              curl -sO https://raw.githubusercontent.com/yourrepo/kubectl-recon.py
              chmod +x kubectl-recon.py
              ./kubectl-recon.py -A --scan-pods --offline-only -o /reports/scan-$(date +%Y%m%d).txt
            volumeMounts:
            - name: reports
              mountPath: /reports
          volumes:
          - name: reports
            persistentVolumeClaim:
              claimName: security-reports
          restartPolicy: OnFailure
```

### GitHub Actions (CI/CD)
```yaml
name: Security Scan
on: [pull_request]
jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: azure/k8s-set-context@v1
        with:
          kubeconfig: ${{ secrets.KUBE_CONFIG }}
      - name: Run offline security scan
        run: |
          python kubectl-recon.py -n staging --scan-pods --offline-only -o scan.txt
          cat scan.txt
      - name: Fail on critical issues
        run: |
          if grep -q "🚨" scan.txt; then
            echo "Critical security issues detected!"
            exit 1
          fi
```

### Bash Script (Scheduled Report)
```bash
#!/bin/bash
# weekly-security-scan.sh

NAMESPACES="prod staging dev"
REPORT_DIR="/var/reports/security"
DATE=$(date +%Y%m%d)

for ns in $NAMESPACES; do
  echo "Scanning namespace: $ns"
  kubectl recon -n $ns \
    --scan-pods \
    --scan-logs \
    --offline-only \
    -o "$REPORT_DIR/${ns}-scan-${DATE}.md"
done

# Email summary (optional)
mail -s "Weekly Security Scan Results" security@company.com < "$REPORT_DIR/prod-scan-${DATE}.md"
```

---

## Best Practices

1. **Start with offline-only**: Quick wins without API setup
2. **Run offline scans frequently**: Daily/per-deploy in CI/CD
3. **Run full AI analysis weekly**: Deep dive with AI insights
4. **Save all reports**: Track improvements over time
5. **Fix CRITICAL first**: Prioritize by severity
6. **Combine scans**: Use both `--scan-pods` and `--scan-logs` together
7. **Use batch mode**: For clusters with 100+ resources
8. **Namespace isolation**: Test new apps in separate namespace first
