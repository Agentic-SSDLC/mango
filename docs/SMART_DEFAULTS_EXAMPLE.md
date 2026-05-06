# Smart Defaults Example

This document shows what happens when you use the simple `kubectl recon -A` command with smart defaults.

## The Command

```bash
kubectl recon -A -o cluster-scan.md
```

That's it! No need to specify flags - the tool detects your cluster size and optimizes automatically.

## Example Output - Small Cluster (45 pods)

```
🔍 Detected 45 pods in cluster
💡 Auto-enabling --comprehensive (pod+log scanning) for comprehensive cluster audit

⚡ Running offline analysis on cluster events...
🕵️  Scanning pod logs for sensitive patterns (Tail: 50 lines)...
⚡ Scanning 45 pods with 10 parallel workers...
  Progress: 10/45 pods scanned
  Progress: 20/45 pods scanned
  ...
```

**What happened:**
- ✅ Detected 45 pods (small cluster)
- ✅ Auto-enabled `--comprehensive` for comprehensive scanning
- ✅ Standard mode (no batching needed for small cluster)
- ✅ Default 10 parallel workers

**Effective command:**
```bash
kubectl recon -A --comprehensive -o cluster-scan.md
```

## Example Output - Medium Cluster (150 pods)

```
🔍 Detected 150 pods in cluster
💡 Auto-enabling --comprehensive (pod+log scanning) for comprehensive cluster audit
💡 Auto-enabling --offline-only mode (cluster has 150 pods)
   AI analysis is slow for large clusters. Use --pods-only for AI on specific issues.
💡 Auto-tuning parallel workers to 15 (medium cluster)

⚡ Running offline analysis on cluster events...
🕵️  Scanning pod logs for sensitive patterns (Tail: 50 lines)...
⚡ Scanning 150 pods with 15 parallel workers...
  Progress: 10/150 pods scanned
  Progress: 20/150 pods scanned
  ...
```

**What happened:**
- ✅ Detected 150 pods (medium cluster)
- ✅ Auto-enabled `--comprehensive` for comprehensive scanning
- ✅ Auto-enabled `--offline-only` (AI doesn't scale well past 100 pods)
- ✅ Auto-tuned workers to 15 for better performance

**Effective command:**
```bash
kubectl recon -A --comprehensive --offline-only --parallel-workers 15 -o cluster-scan.md
```

## Example Output - Large Cluster (350 pods)

```
🔍 Detected 350 pods in cluster
💡 Auto-enabling --comprehensive (pod+log scanning) for comprehensive cluster audit
💡 Auto-enabling --offline-only mode (cluster has 350 pods)
   AI analysis is slow for large clusters. Use --pods-only for AI on specific issues.
💡 Auto-enabling --namespace-batch mode for optimal performance (350 pods)
💡 Auto-tuning parallel workers to 15 (medium cluster)

🚀 NAMESPACE-BATCHED SCAN MODE (Optimized for Large Clusters)
======================================================================
📋 Found 12 namespaces to scan
⚙️  Settings: max_pods=unlimited, parallel_workers=15
======================================================================

📍 [1/12] Processing namespace: production
----------------------------------------------------------------------
  Found 87 pods in production
🔒 Running comprehensive pod security scan...
🕵️  Scanning pod logs for sensitive patterns (Tail: 50 lines)...
⚡ Scanning 87 pods with 15 parallel workers...
  Progress: 10/87 pods scanned
  Progress: 20/87 pods scanned
  ...
  Progress: 87/87 pods scanned

📍 [2/12] Processing namespace: staging
----------------------------------------------------------------------
  Found 45 pods in staging
...
```

**What happened:**
- ✅ Detected 350 pods (large cluster)
- ✅ Auto-enabled `--comprehensive` for comprehensive scanning
- ✅ Auto-enabled `--offline-only` (AI doesn't scale)
- ✅ Auto-enabled `--namespace-batch` (5-10x faster for 200+ pods)
- ✅ Auto-tuned workers to 15
- ✅ Real-time progress per namespace

**Effective command:**
```bash
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 15 -o cluster-scan.md
```

## Example Output - Very Large Cluster (750 pods)

```
🔍 Detected 750 pods in cluster
💡 Auto-enabling --comprehensive (pod+log scanning) for comprehensive cluster audit
💡 Auto-enabling --offline-only mode (cluster has 750 pods)
   AI analysis is slow for large clusters. Use --pods-only for AI on specific issues.
💡 Auto-enabling --namespace-batch mode for optimal performance (750 pods)
💡 Auto-tuning parallel workers to 20 (large cluster)

🚀 NAMESPACE-BATCHED SCAN MODE (Optimized for Large Clusters)
======================================================================
📋 Found 25 namespaces to scan
⚙️  Settings: max_pods=unlimited, parallel_workers=20
======================================================================

📍 [1/25] Processing namespace: production
----------------------------------------------------------------------
  Found 142 pods in production
🔒 Running comprehensive pod security scan...
🕵️  Scanning pod logs for sensitive patterns (Tail: 50 lines)...
⚡ Scanning 142 pods with 20 parallel workers...
  Progress: 10/142 pods scanned
  Progress: 20/142 pods scanned
  ...
```

**What happened:**
- ✅ Detected 750 pods (very large cluster)
- ✅ Auto-enabled `--comprehensive` for comprehensive scanning
- ✅ Auto-enabled `--offline-only` (AI doesn't scale)
- ✅ Auto-enabled `--namespace-batch` (essential for this size)
- ✅ Auto-tuned workers to 20 (maximum parallelization)

**Effective command:**
```bash
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 20 -o cluster-scan.md
```

## Overriding Smart Defaults

If you want to force specific behavior:

### Force AI Analysis (Not Recommended for Large Clusters)

```bash
# Skip auto-enabling --offline-only (requires API key)
kubectl recon -A --comprehensive -o audit.md
```

This will try to send all pods to Gemini AI. May fail for large clusters due to rate limits.

### Scan Only Pods (No Logs)

```bash
# Explicitly specify what to scan
kubectl recon -A --scan-pods -o pod-scan.md
```

Smart defaults only apply when you don't specify scan flags.

### Manual Performance Tuning

```bash
# Override auto-tuned workers
kubectl recon -A --parallel-workers 30 -o scan.md

# Force namespace-batch even for small clusters
kubectl recon -A --namespace-batch -o scan.md

# Disable namespace-batch for large clusters (not recommended)
kubectl recon -A --scan-pods --scan-logs --offline-only -o scan.md
```

## Smart Defaults Logic

Here's what happens under the hood:

```
User runs: kubectl recon -A

1. Count pods in cluster
   └─> kubectl get pods -A | wc -l

2. If user didn't specify scan flags (--scan-pods, --scan-logs, etc):
   └─> Auto-enable --comprehensive (comprehensive scanning)

3. If cluster >= 100 pods AND user didn't specify AI/offline mode:
   └─> Auto-enable --offline-only (AI doesn't scale)

4. If cluster >= 200 pods AND offline mode is on:
   └─> Auto-enable --namespace-batch (5-10x faster)

5. If using default --parallel-workers (10):
   ├─> If cluster > 500 pods: Set to 20
   └─> If cluster > 200 pods: Set to 15

6. Show user what was auto-enabled
7. Run scan with optimized settings
```

## Benefits of Smart Defaults

### Before (Manual Optimization Required)

```bash
# User had to know:
# - Cluster size
# - Which flags to use
# - Optimal worker count
# - When to use namespace-batch

# Small cluster
kubectl recon -A --comprehensive -o scan.md

# Medium cluster
kubectl recon -A --comprehensive --offline-only --parallel-workers 15 -o scan.md

# Large cluster
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 15 -o scan.md

# Very large cluster
kubectl recon -A --comprehensive --offline-only --namespace-batch --parallel-workers 20 -o scan.md
```

### After (Smart Defaults)

```bash
# Same command for any cluster size!
kubectl recon -A -o scan.md

# Tool automatically applies optimal settings
```

## When Smart Defaults Don't Apply

Smart defaults are **NOT** applied when:

1. You specify any scan flag explicitly:
   - `--scan-pods`
   - `--scan-logs`
   - `--comprehensive`
   - `--pods-only`
   - `--recon`
   - `--offline-only`

2. You specify performance flags explicitly:
   - `--namespace-batch`
   - `--parallel-workers`
   - `--max-pods`

3. You're scanning a single namespace:
   - `-n namespace` (not using `-A`)

**Example:**
```bash
# Smart defaults apply (no flags specified)
kubectl recon -A -o scan.md

# Smart defaults DON'T apply (--scan-pods specified)
kubectl recon -A --scan-pods -o scan.md

# Smart defaults DON'T apply (single namespace)
kubectl recon -n production -o scan.md
```

## FAQ

**Q: Can I see what settings were applied?**

A: Yes! The tool prints them:
```
🔍 Detected 350 pods in cluster
💡 Auto-enabling --comprehensive (pod+log scanning) for comprehensive cluster audit
💡 Auto-enabling --offline-only mode (cluster has 350 pods)
💡 Auto-enabling --namespace-batch mode for optimal performance (350 pods)
💡 Auto-tuning parallel workers to 15 (medium cluster)
```

**Q: Will smart defaults enable AI analysis for small clusters?**

A: No, smart defaults only enable `--comprehensive` (scanning). For AI analysis, you need to have your API key configured. For clusters < 100 pods, AI analysis is enabled if you have an API key. For clusters >= 100 pods, AI is auto-disabled because it's too slow.

**Q: Can I force AI for a large cluster?**

A: Yes, specify `--comprehensive` explicitly (without `--offline-only`):
```bash
kubectl recon -A --comprehensive -o scan.md
```

But this will be slow and may hit rate limits.

**Q: What if cluster size detection fails?**

A: Smart defaults are skipped and you get the standard behavior (no auto-optimization). No errors or failures.

**Q: Does this work in air-gapped environments?**

A: Yes! Pod counting uses `kubectl` which works offline. Smart defaults will still be applied.

## Summary

**Simple command for any cluster:**
```bash
kubectl recon -A -o cluster-scan.md
```

**What you get:**
- ✅ Automatic cluster size detection
- ✅ Optimal performance settings
- ✅ Comprehensive security scanning
- ✅ No need to memorize flags
- ✅ Works for clusters of any size (5 to 5000+ pods)

**The tool does the thinking for you - just run the command!**
