# Output Truncation Explained

## Why Does Output Get Truncated?

By default, kubectl-recon truncates long lists in offline and recon modes to keep output **readable and manageable**. This is especially important when:

- Scanning large clusters with hundreds of pods
- Many security findings (e.g., 50+ pods running as root)
- Large numbers of secrets or service accounts
- Reviewing output in a terminal

**Without truncation**, you might get thousands of lines of repetitive findings that are hard to parse and analyze.

## What Gets Truncated (Default Behavior)

### Pod Security Scan (`--scan-pods --offline-only`)

**Per severity level:**
- Shows first **20 findings**
- If more exist, shows: `... and X more HIGH findings`

**Example:**
```
### HIGH (47 issues)
⚠️  production/api-1[web]: Running as ROOT (UID 0)
⚠️  production/api-2[web]: Running as ROOT (UID 0)
... (18 more shown)
⚠️  production/worker-1[app]: Running as ROOT (UID 0)
... and 27 more HIGH findings
(Use --full-output to see all findings)
```

### Recon Mode (`--recon`)

**Service Accounts:**
- Shows first **10 service accounts**
- If more exist, shows: `... and X more`

**Secrets:**
- Shows first **15 secrets**
- If more exist, shows: `... and X more`

**Example:**
```
## Service Accounts (42 found)

  • production/api-service (2 secrets)
  • production/monitoring (1 secrets)
  ... (8 more shown)
  • production/worker-sa (3 secrets)
  ... and 32 more
  (Use --full-output to see all service accounts)
```

### Skipped Resources (Permission Errors)

**In stderr output:**
- Shows first **10 skipped resource types**
- If more exist, shows: `... and X more`

**Example:**
```
⚠️  WARNING: Audit is INCOMPLETE - 23 resource type(s) could not be accessed
   Skipped resources: pods, deployments, services, configmaps, secrets, roles, rolebindings, networkpolicies, ingresses, limitranges
   ... and 13 more (use --full-output to see all)
```

## How to Get Complete Output: `--full-output`

Add the `--full-output` flag to disable all truncation:

```bash
# Show ALL pod security findings (no truncation)
kubectl recon -n production --scan-pods --offline-only --full-output

# Show ALL service accounts and secrets in recon
kubectl recon -n production --recon --full-output

# Combine with verbose for maximum detail
kubectl recon -n production --scan-pods --offline-only --verbose --full-output
```

## Comparison: Default vs. Full Output

### Default Output (Truncated)

**Pros:**
- ✅ Readable and manageable
- ✅ Quick to review
- ✅ Highlights severity distribution
- ✅ Works well in terminal
- ✅ Easier to identify patterns

**Cons:**
- ❌ May miss specific edge cases
- ❌ Doesn't show every single finding

**When to use:**
- Daily/weekly reviews
- Quick security checks
- Initial assessments
- Terminal output

**Example size:** 2-5 KB for 50 pods

### Full Output (`--full-output`)

**Pros:**
- ✅ Complete visibility
- ✅ Every finding documented
- ✅ Comprehensive audit trail
- ✅ Good for compliance/reports

**Cons:**
- ❌ Can be VERY long (100+ KB)
- ❌ Hard to read in terminal
- ❌ May obscure key issues

**When to use:**
- Compliance audits
- Detailed forensics
- Saving to file (not terminal)
- Programmatic parsing

**Example size:** 50-200 KB for 50 pods

## Best Practices

### 1. Use Default for Terminal Review

```bash
# Quick review in terminal
kubectl recon -n prod --scan-pods --offline-only --verbose
```

Scan output, see the summary, identify what needs attention.

### 2. Use Full Output for Files

```bash
# Comprehensive report saved to file
kubectl recon -n prod --scan-pods --offline-only --full-output -o complete-audit.md
```

Then review the file in your editor or share with team.

### 3. Use Full Output for Programmatic Analysis

```bash
# Generate complete JSON-like output for parsing
kubectl recon -n prod --scan-pods --offline-only --full-output -o findings.txt

# Parse with grep, awk, etc.
grep "🚨" findings.txt | wc -l  # Count CRITICAL findings
```

### 4. Combine Flags Intelligently

```bash
# Maximum information for compliance
kubectl recon -n prod \
  --comprehensive \
  --offline-only \
  --verbose \
  --full-output \
  -o quarterly-audit-$(date +%Y%m%d).md
```

## Examples

### Example 1: Default Truncated Output

```bash
kubectl recon -n production --scan-pods --offline-only
```

**Output:**
```
--- OFFLINE POD SECURITY SCAN ---
Scanned 87 of 87 pods. Found 156 potential security issues:

### CRITICAL (3 issues)
🚨 production/monitoring[prometheus]: PRIVILEGED container
🚨 production/api-gateway[nginx]: Uses HOST NETWORK
🚨 production/admin[admin]: Mounts SENSITIVE host path '/var/run/docker.sock'

### HIGH (64 issues)
⚠️  production/api-1[web]: Running as ROOT (UID 0)
⚠️  production/api-2[web]: Running as ROOT (UID 0)
⚠️  production/api-3[web]: Running as ROOT (UID 0)
... (17 more similar)
⚠️  production/worker-20[app]: Running as ROOT (UID 0)
... and 44 more HIGH findings
(Use --full-output to see all findings)

### MEDIUM (72 issues)
⚠️  production/api-1[web]: No resource LIMITS set
⚠️  production/api-2[web]: No resource LIMITS set
... (18 more similar)
... and 52 more MEDIUM findings
(Use --full-output to see all findings)

### LOW (17 issues)
ℹ️  production/api-1[web]: No liveness probe
... (19 more similar)
... and 0 more LOW findings

--- CHECKS PERFORMED ---
✓ Privileged containers and host namespace access
...
```

**Benefits:**
- Quick to scan (under 100 lines)
- See severity distribution immediately
- Identify critical issues fast

### Example 2: Full Output

```bash
kubectl recon -n production --scan-pods --offline-only --full-output -o full-report.txt
```

**Output:**
```
--- OFFLINE POD SECURITY SCAN ---
Scanned 87 of 87 pods. Found 156 potential security issues:

### CRITICAL (3 issues)
🚨 production/monitoring[prometheus]: PRIVILEGED container
🚨 production/api-gateway[nginx]: Uses HOST NETWORK
🚨 production/admin[admin]: Mounts SENSITIVE host path '/var/run/docker.sock'

### HIGH (64 issues)
⚠️  production/api-1[web]: Running as ROOT (UID 0)
⚠️  production/api-2[web]: Running as ROOT (UID 0)
⚠️  production/api-3[web]: Running as ROOT (UID 0)
⚠️  production/api-4[web]: Running as ROOT (UID 0)
... (60 more lines - ALL 64 findings shown)
⚠️  production/worker-64[app]: Running as ROOT (UID 0)

### MEDIUM (72 issues)
⚠️  production/api-1[web]: No resource LIMITS set
⚠️  production/api-2[web]: No resource LIMITS set
... (70 more lines - ALL 72 findings shown)
⚠️  production/cache-8[redis]: No memory limit

### LOW (17 issues)
ℹ️  production/api-1[web]: No liveness probe
... (16 more lines - ALL 17 findings shown)

--- CHECKS PERFORMED ---
✓ Privileged containers and host namespace access
...
```

**File size:** ~50 KB (vs. 3 KB for truncated)

**Benefits:**
- Every finding documented
- Complete audit trail
- Searchable and parseable

### Example 3: Recon Mode Comparison

**Default (Truncated):**
```bash
kubectl recon -n production --recon
```

```
## Service Accounts (42 found)
  • production/api-service (2 secrets)
  • production/monitoring (1 secrets)
  • production/backup-sa (3 secrets)
  ... (7 more)
  ... and 32 more
  (Use --full-output to see all service accounts)

## Secrets (87 found)
  • production/db-credentials (Opaque)
  • production/api-keys (Opaque)
  ... (13 more)
  ... and 72 more
  (Use --full-output to see all secrets)
```

**Full Output:**
```bash
kubectl recon -n production --recon --full-output
```

```
## Service Accounts (42 found)
  • production/api-service (2 secrets)
  • production/monitoring (1 secrets)
  • production/backup-sa (3 secrets)
  ... (all 42 listed)
  • production/worker-sa-42 (1 secrets)

## Secrets (87 found)
  • production/db-credentials (Opaque)
  • production/api-keys (Opaque)
  ... (all 87 listed)
  • production/tls-cert-87 (kubernetes.io/tls)
```

## Performance Impact

**Truncation happens during formatting**, not during scanning:
- ✅ Scan time: **SAME** (both modes scan all resources)
- ✅ Memory usage: **SAME** (findings stored in memory either way)
- ⚠️ Output time: Slightly slower with `--full-output` (more text to write)
- ⚠️ File size: Much larger with `--full-output`

**Conclusion:** Use `--full-output` freely - it doesn't slow down scanning.

## Workflow Recommendations

### Daily Checks (Terminal)
```bash
kubectl recon -n prod --scan-pods --offline-only
# Review output in terminal, no file needed
```

### Weekly Reviews (File)
```bash
kubectl recon -n prod --scan-pods --offline-only --verbose -o weekly-scan.md
# Default truncation keeps file readable
```

### Monthly Compliance (Full File)
```bash
kubectl recon -n prod --comprehensive --offline-only --verbose --full-output -o compliance-$(date +%Y%m%d).md
# Complete documentation for auditors
```

### CI/CD Pipeline (Full File)
```bash
kubectl recon -n staging --scan-pods --offline-only --full-output -o scan.txt

# Parse for CRITICAL issues
CRITICAL_COUNT=$(grep -c "🚨" scan.txt)
if [ "$CRITICAL_COUNT" -gt 0 ]; then
    echo "Found $CRITICAL_COUNT critical issues!"
    grep "🚨" scan.txt  # Show all critical issues
    exit 1
fi
```

## Tips

### 1. Redirect vs. Save to File

```bash
# Using redirect (terminal scrollback preserved)
kubectl recon -n prod --scan-pods --offline-only > scan.txt
# Then review: less scan.txt

# Using -o flag (cleaner, recommended)
kubectl recon -n prod --scan-pods --offline-only -o scan.txt
```

### 2. Grep for Patterns

```bash
# With full output
kubectl recon -n prod --scan-pods --offline-only --full-output -o full.txt

# Find all privileged containers
grep "PRIVILEGED" full.txt

# Find all root containers
grep "ROOT (UID 0)" full.txt

# Count by severity
grep "🚨" full.txt | wc -l  # CRITICAL
grep "⚠️ " full.txt | wc -l  # HIGH/MEDIUM
```

### 3. Combine with Other Tools

```bash
# Generate full report
kubectl recon -n prod --scan-pods --offline-only --full-output -o findings.txt

# Extract unique issue types
grep "^🚨\|^⚠️" findings.txt | cut -d':' -f2- | sort -u

# Create CSV for spreadsheet
grep "^🚨\|^⚠️" findings.txt | sed 's/[🚨⚠️]//' | tr ':' ',' > findings.csv
```

## FAQ

**Q: Does --full-output work with AI modes?**
A: No, `--full-output` only affects offline and recon modes. AI analysis always sends complete data.

**Q: Can I control truncation per severity?**
A: Not currently. It's all or nothing: default (20 per severity) or full (all findings).

**Q: Does verbose mode affect truncation?**
A: No, `--verbose` adds explanations. `--full-output` removes truncation. They're independent.

**Q: What if I have 1000+ findings?**
A: Without `--full-output`, you'll see summaries. With `--full-output`, you'll get a massive file. Consider:
  - Fix the obvious issues first
  - Use grep/awk to filter
  - Review severity by severity

**Q: Can I customize truncation limits?**
A: Not via CLI flags. You can edit the code (change `[:20]` to `[:50]`, etc.).

**Q: Will full output break my terminal?**
A: It might scroll a lot! Use `-o` to save to file instead:
```bash
kubectl recon -n prod --scan-pods --offline-only --full-output -o report.md
```

## Summary

| Flag | Output | Best For | File Size |
|------|--------|----------|-----------|
| (default) | Truncated | Terminal review, daily checks | 2-5 KB |
| `--full-output` | Complete | Compliance, parsing, archives | 50-200 KB |
| `--verbose` | Enhanced | Learning, remediation | +30% |
| `--verbose --full-output` | Maximum | Complete audit trail | 100-300 KB |

**General rule:** If viewing in terminal → use default. If saving to file → use `--full-output`.
