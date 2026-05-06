# Performance Optimization Guide

This guide helps you scan large Kubernetes clusters efficiently.

## TL;DR - Just Use Smart Defaults

**The easiest way to scan any cluster:**

```bash
kubectl recon -A -o cluster-scan.md
```

The tool automatically detects your cluster size and applies optimal settings. That's it!

**What it does automatically:**
- 🔍 Counts pods in your cluster
- 🤖 Enables comprehensive scanning (`--comprehensive`)
- 🚀 Enables offline mode for clusters with 100+ pods
- ⚡ Enables namespace batching for clusters with 200+ pods
- 🎯 Tunes parallel workers (10-20) based on cluster size
- 📊 Shows you what optimizations were applied

**Example:**
```
🔍 Detected 347 pods in cluster
💡 Auto-enabling --comprehensive (pod+log scanning) for comprehensive cluster audit
💡 Auto-enabling --offline-only mode (cluster has 347 pods)
💡 Auto-enabling --namespace-batch mode for optimal performance (347 pods)
💡 Auto-tuning parallel workers to 15 (medium cluster)

🚀 NAMESPACE-BATCHED SCAN MODE (Optimized for Large Clusters)
...
```

**Read on if you want to understand the optimizations or manually tune settings.**

### Overriding Smart Defaults

The smart defaults work for 95% of use cases, but you can override them:

```bash
# Disable auto-optimizations (use exactly what you specify)
kubectl recon -A --scan-pods  # Only pod scanning, no auto-enable of --comprehensive

# Force AI analysis even for large clusters
kubectl recon -A --comprehensive  # AI mode (no --offline-only auto-enabled)

# Manual control of all settings
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 25
```

---

## The Problem

Scanning a full cluster with `-A/--all-namespaces` can be slow due to:

1. **Sequential pod processing** - Each pod is scanned one at a time
2. **API rate limits** - Kubernetes API throttles excessive requests
3. **Large payloads** - Sending 1000s of resources to Gemini AI
4. **Memory usage** - Loading all cluster resources at once

For clusters with 100+ pods, standard scans can take 10-30 minutes or fail due to rate limiting.

## The Solution: Namespace-Batched Mode

The `--namespace-batch` flag processes one namespace at a time, dramatically improving performance.

### How It Works

Instead of:
```
1. Fetch ALL pods from ALL namespaces → [1000 pods]
2. Scan all 1000 pods sequentially
3. Send everything to AI
```

It does:
```
1. List namespaces → [prod, staging, dev, ...]
2. For each namespace:
   a. Fetch pods in this namespace only → [~50 pods]
   b. Scan with parallel workers (10x faster)
   c. Aggregate results
3. Generate combined report
```

### Performance Comparison

| Cluster Size | Standard `-A` | With `--namespace-batch` | Speedup |
|--------------|---------------|-------------------------|---------|
| 50 pods | 2 min | 30 sec | 4x |
| 200 pods | 10 min | 2 min | 5x |
| 500 pods | 30+ min (often fails) | 5 min | 6x+ |
| 1000+ pods | Often fails | 8-10 min | 10x+ |

## Usage Examples

### Basic Namespace-Batched Scan

```bash
# Fast offline scan of entire cluster
kubectl recon -A --comprehensive --offline-only --namespace-batch -o cluster-scan.md
```

**What you get:**
- ✅ Progress updates showing current namespace
- ✅ All security findings aggregated across cluster
- ✅ 5-10x faster than standard `-A` mode

### With Performance Tuning

```bash
# Increase parallel workers for even more speed
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 20

# For very large clusters, sample pods
kubectl recon -A --comprehensive --offline-only --namespace-batch --max-pods 100 -o report.md
```

### Sampling Large Clusters

For clusters with 1000+ pods, sampling gives you quick insights:

```bash
# Scan first 50 pods per namespace (representative sample)
kubectl recon -A --scan-pods --offline-only --namespace-batch --max-pods 50

# Get quick overview in 2-3 minutes
kubectl recon -A --comprehensive --offline-only --namespace-batch --max-pods 30 --parallel-workers 15
```

**Sampling strategy:**
- Random selection from each namespace
- Finds common issues quickly
- Good for initial assessments
- Run full scan (no `--max-pods`) for compliance

## Performance Options Reference

### --namespace-batch

**What it does:** Processes namespaces sequentially instead of all at once

**When to use:**
- ✅ Clusters with 50+ namespaces
- ✅ Clusters with 200+ total pods
- ✅ When you get API rate limit errors
- ✅ For better progress visibility

**When NOT to use:**
- ❌ Single namespace scans (use `-n namespace` instead)
- ❌ Small clusters (< 50 pods) - standard mode is fine
- ❌ When you need AI analysis (namespace-batch is offline-only)

**Example:**
```bash
kubectl recon -A --comprehensive --offline-only --namespace-batch
```

### --parallel-workers N

**What it does:** Controls how many pods are scanned simultaneously

**Default:** 10 workers

**When to adjust:**
- Increase (15-20): Faster scans, more API load
- Decrease (5): Reduce API load, avoid rate limits
- Very large clusters: Start with 10, increase if no rate limit errors

**Example:**
```bash
# Aggressive parallelization (fast cluster with good API quota)
kubectl recon -A --comprehensive --offline-only --parallel-workers 20

# Conservative (cluster with API throttling)
kubectl recon -A --comprehensive --offline-only --parallel-workers 5
```

### --max-pods N

**What it does:** Limits total pods scanned using random sampling

**When to use:**
- ✅ Initial assessment of very large cluster
- ✅ Quick security check (daily monitoring)
- ✅ Finding common issues across cluster
- ✅ When time is limited

**When NOT to use:**
- ❌ Compliance audits (need 100% coverage)
- ❌ Detailed security review
- ❌ Small clusters (< 100 pods) - scan everything

**Example:**
```bash
# Quick scan - sample 100 pods randomly across cluster
kubectl recon -A --scan-pods --offline-only --max-pods 100

# With namespace-batch: 50 pods per namespace
kubectl recon -A --comprehensive --offline-only --namespace-batch --max-pods 50
```

## Decision Tree

```
Do you need to scan the full cluster (-A)?
│
├─ YES: How many total pods?
│  │
│  ├─ < 50 pods
│  │  └─ Use: kubectl recon -A --comprehensive --offline-only
│  │
│  ├─ 50-200 pods
│  │  └─ Use: kubectl recon -A --comprehensive --offline-only --parallel-workers 15
│  │
│  ├─ 200-500 pods
│  │  └─ Use: kubectl recon -A --comprehensive --offline-only --namespace-batch
│  │
│  └─ 500+ pods
│     │
│     ├─ Full scan needed (compliance)?
│     │  └─ Use: kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 20
│     │
│     └─ Quick assessment?
│        └─ Use: kubectl recon -A --comprehensive --offline-only --namespace-batch --max-pods 100
│
└─ NO: Scanning specific namespace
   └─ Use: kubectl recon -n namespace --comprehensive
```

## Common Issues and Solutions

### "API rate limit exceeded"

**Problem:** Too many concurrent API requests

**Solution:**
```bash
# Reduce parallel workers
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 5

# Or add delays between namespaces (modify script)
```

### "Scan takes too long"

**Problem:** Large cluster, sequential processing

**Solution:**
```bash
# Use namespace-batch mode with increased workers
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 20

# Or sample pods
kubectl recon -A --comprehensive --offline-only --namespace-batch --max-pods 100
```

### "Out of memory"

**Problem:** Loading too many resources at once

**Solution:**
```bash
# Namespace-batch mode processes one namespace at a time
kubectl recon -A --comprehensive --offline-only --namespace-batch

# Also ensure you're using --offline-only (AI analysis uses more memory)
```

### "Scan hangs/freezes"

**Problem:** Stuck on problematic pod or namespace

**Solution:**
```bash
# Use namespace-batch to see progress
kubectl recon -A --comprehensive --offline-only --namespace-batch

# Scan specific namespaces individually to isolate problem
kubectl recon -n problematic-namespace --comprehensive --offline-only
```

## Best Practices

### 1. Start with Namespace-Batch for Large Clusters

For any cluster > 200 pods, always use `--namespace-batch`:

```bash
kubectl recon -A --comprehensive --offline-only --namespace-batch -o scan-$(date +%Y%m%d).md
```

### 2. Use Sampling for Daily Checks

Quick daily security checks with sampling:

```bash
# Cron job: Daily quick scan
kubectl recon -A --scan-pods --offline-only --namespace-batch --max-pods 50 -o daily-scan.md
```

### 3. Full Scans for Weekly Reviews

Complete scan weekly for thorough review:

```bash
# Weekly: Full comprehensive scan
kubectl recon -A --comprehensive --offline-only --namespace-batch --full-output -o weekly-scan.md
```

### 4. Tune Workers Based on Cluster

Test different worker counts:

```bash
# Start conservative
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 10

# If no rate limit errors, increase
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 20
```

### 5. Monitor Progress

Namespace-batch mode shows real-time progress:

```
📍 [5/23] Processing namespace: production
  Found 47 pods in production
⚡ Scanning 47 pods with 10 parallel workers...
  Progress: 10/47 pods scanned
  Progress: 20/47 pods scanned
  ...
```

## Advanced: Combining with CI/CD

For automated cluster scanning in CI/CD:

```bash
#!/bin/bash
# ci-cluster-scan.sh

# Optimized for large clusters
kubectl recon -A \
  --comprehensive \
  --offline-only \
  --namespace-batch \
  --parallel-workers 15 \
  --max-pods 100 \
  --format sarif \
  -o results.sarif

# Check for critical issues
CRITICAL=$(jq '[.runs[0].results[] | select(.properties.severity=="CRITICAL")] | length' results.sarif)

if [ "$CRITICAL" -gt 0 ]; then
  echo "❌ Found $CRITICAL CRITICAL security issues!"
  exit 1
fi

echo "✅ Security scan passed"
```

## FAQ

**Q: Can I use --namespace-batch with AI analysis?**

A: No, namespace-batch mode is optimized for offline scanning only. For AI analysis of large clusters, use `--batch-size` instead:

```bash
kubectl recon -A --comprehensive --batch-size 50 --concurrency 3
```

**Q: How does --max-pods sampling work?**

A: Random selection. If you have 500 pods and set `--max-pods 100`, it randomly selects 100 pods to scan. Results are statistically representative but not exhaustive.

**Q: Will I miss critical issues with sampling?**

A: Possibly. Sampling finds *common* issues quickly. For compliance or thorough security reviews, always do a full scan (no `--max-pods`).

**Q: Can I specify which namespaces to scan?**

A: Not currently with namespace-batch mode. For selective scanning:

```bash
# Scan specific namespaces individually
for ns in prod staging; do
  kubectl recon -n $ns --comprehensive --offline-only -o scan-$ns.md
done
```

**Q: How do I know what worker count to use?**

A: Start with default (10). If you see rate limit errors, decrease. If scan is slow and no errors, increase. Most clusters work well with 10-15 workers.

## Summary

### 🌟 Simple Recommendation

**For any cluster, just use:**
```bash
kubectl recon -A -o cluster-scan.md
```

The tool automatically detects your cluster size and applies optimal settings.

### 🔧 Advanced Tuning (if needed)

For manual control of large cluster scans:

1. **Always use** `--namespace-batch` for clusters > 200 pods
2. **Tune** `--parallel-workers` based on your cluster's API quota (10-20)
3. **Sample** with `--max-pods` for quick checks, full scan for compliance
4. **Monitor** progress output to identify slow namespaces
5. **Iterate** - adjust settings based on your cluster's performance

**Manual command for large clusters:**
```bash
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 15 -o report.md
```

### Smart Defaults Reference

| Cluster Size | Auto-Enabled Flags | Result |
|--------------|-------------------|--------|
| < 100 pods | `--comprehensive` | Comprehensive scan, standard mode |
| 100-199 pods | `--comprehensive`, `--offline-only` | Comprehensive scan, offline (no AI) |
| 200-499 pods | `--comprehensive`, `--offline-only`, `--namespace-batch`, `--parallel-workers 15` | Fast batched scan |
| 500+ pods | `--comprehensive`, `--offline-only`, `--namespace-batch`, `--parallel-workers 20` | Very fast batched scan |

**Bottom line:** The smart defaults give you the best balance of speed, reliability, and coverage without needing to know the internals!
