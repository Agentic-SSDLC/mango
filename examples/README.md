# kubectl-recon CI/CD Examples

This directory contains ready-to-use CI/CD configuration examples for integrating kubectl-recon into your pipeline.

## Available Examples

### GitHub Actions
- **File:** [github-actions.yml](github-actions.yml)
- **Platform:** GitHub
- **Features:**
  - Automatic SARIF upload to GitHub Code Scanning
  - Security alerts in Pull Requests
  - Artifact upload for reports
  - Optional PR comments with summary
  - Quality gate (fail on critical issues)

**Usage:**
```bash
cp examples/github-actions.yml .github/workflows/k8s-security.yml
# Edit the file to configure your cluster connection
git add .github/workflows/k8s-security.yml
git commit -m "Add K8s security scanning"
```

### GitLab CI/CD
- **File:** [gitlab-ci.yml](gitlab-ci.yml)
- **Platform:** GitLab
- **Features:**
  - SARIF integration with GitLab Security Dashboard
  - Merge Request security widget
  - Artifact storage
  - Quality gate job

**Usage:**
```bash
cp examples/gitlab-ci.yml .gitlab-ci.yml
# Edit the file to configure your cluster connection
git add .gitlab-ci.yml
git commit -m "Add K8s security scanning"
```

### Generic CI/CD Script
- **File:** [ci-scan.sh](ci-scan.sh)
- **Platform:** Any (Jenkins, CircleCI, Travis, Bamboo, etc.)
- **Features:**
  - Bash script (no platform dependencies)
  - SARIF and Markdown output
  - Colored console output
  - Summary statistics
  - Configurable quality gates

**Usage:**
```bash
# In your CI/CD pipeline
./examples/ci-scan.sh

# With custom configuration
NAMESPACE=production FAIL_ON_CRITICAL=true ./examples/ci-scan.sh
```

## Quick Start

### 1. Choose Your Platform

Pick the example that matches your CI/CD platform:
- GitHub → `github-actions.yml`
- GitLab → `gitlab-ci.yml`
- Other → `ci-scan.sh`

### 2. Configure Cluster Access

All examples need kubectl configured. Common methods:

**Using Kubeconfig Secret:**
```yaml
# GitHub Actions
- name: Configure kubectl
  run: |
    echo "${{ secrets.KUBECONFIG }}" > kubeconfig
    export KUBECONFIG=kubeconfig

# GitLab CI
before_script:
  - echo "$KUBECONFIG_CONTENT" > kubeconfig
  - export KUBECONFIG=kubeconfig
```

**Using Cloud Provider CLI:**

AWS EKS:
```bash
aws eks update-kubeconfig --region us-east-1 --name my-cluster
```

GCP GKE:
```bash
gcloud container clusters get-credentials my-cluster --region us-central1
```

Azure AKS:
```bash
az aks get-credentials --resource-group myRG --name myAKS
```

### 3. Set Namespace

Edit the example to specify your target namespace:
```yaml
NAMESPACE: "production"  # GitLab/GitHub
```
```bash
NAMESPACE=production  # Bash script
```

### 4. Commit and Push

The security scan will run automatically on:
- Pull/Merge requests
- Pushes to main branch
- Scheduled runs (if configured)

## Configuration Options

### Environment Variables

All examples support these configurations:

| Variable | Default | Description |
|----------|---------|-------------|
| `NAMESPACE` | `production` | Kubernetes namespace to scan |
| `FAIL_ON_CRITICAL` | `true` | Fail build if critical issues found |
| `OUTPUT_DIR` | `./security-reports` | Directory for reports (bash script) |

### Scan Modes

Modify the kubectl-recon command flags:

```bash
# Default (comprehensive)
kubectl-recon -n production --comprehensive --offline-only --format sarif -o results.sarif

# Pods only (faster)
kubectl-recon -n production --scan-pods --offline-only --format sarif -o results.sarif

# Full output (no truncation)
kubectl-recon -n production --comprehensive --offline-only --full-output --format sarif -o results.sarif

# Multiple namespaces
kubectl-recon -A --comprehensive --offline-only --format sarif -o results.sarif
```

## Integration Features

### GitHub Code Scanning

After setup, you'll see:
- 🔴 Security alerts in the "Security" tab
- 📝 PR comments for new issues
- 📊 Trend tracking over time

### GitLab Security Dashboard

After setup, you'll see:
- 🔴 Vulnerabilities in Security Dashboard
- 📝 MR security widget
- 📊 Vulnerability trends

### Quality Gates

All examples include optional quality gates:

**Pass/Fail Criteria:**
- ✅ **Pass:** No CRITICAL issues
- ❌ **Fail:** 1+ CRITICAL issues
- ⚠️ **Warning:** HIGH/MEDIUM issues (doesn't fail)

**To disable:**
```yaml
allow_failure: true  # GitHub/GitLab
```
```bash
FAIL_ON_CRITICAL=false  # Bash script
```

## Advanced Usage

### Multiple Namespaces

Scan multiple namespaces in parallel:

```yaml
# GitHub Actions
strategy:
  matrix:
    namespace: [production, staging, development]
steps:
  - run: kubectl-recon -n ${{ matrix.namespace }} --comprehensive --offline-only --format sarif -o results-${{ matrix.namespace }}.sarif
```

### Scheduled Scans

Run security scans on a schedule:

```yaml
# GitHub Actions
on:
  schedule:
    - cron: '0 2 * * 1'  # Every Monday at 2 AM

# GitLab CI
rules:
  - if: '$CI_PIPELINE_SOURCE == "schedule"'
```

### Compare Baseline

Track improvements over time:

```bash
# Save baseline
kubectl-recon -n prod --comprehensive --offline-only --format sarif -o baseline.sarif

# Later, compare
kubectl-recon -n prod --comprehensive --offline-only --format sarif -o current.sarif

# Count differences
BASELINE_ISSUES=$(jq '.runs[0].results | length' baseline.sarif)
CURRENT_ISSUES=$(jq '.runs[0].results | length' current.sarif)
DELTA=$((CURRENT_ISSUES - BASELINE_ISSUES))

if [ $DELTA -gt 0 ]; then
  echo "⚠️ $DELTA new security issues introduced"
fi
```

## Troubleshooting

### "Permission denied" errors

Ensure your CI/CD pipeline has:
- Valid kubectl credentials
- RBAC permissions to list pods/resources
- Network access to Kubernetes API

### "API key required" errors

For offline mode, no API key is needed. If you see this error:
```bash
# Make sure you're using --offline-only
kubectl-recon -n prod --comprehensive --offline-only --format sarif -o results.sarif
```

### SARIF not uploaded to GitHub

Ensure your workflow has the correct permissions:
```yaml
permissions:
  security-events: write  # Required!
  contents: read
```

### No issues reported but I know there are problems

Check:
- Namespace name is correct
- Pods are running (not pending/failed)
- RBAC permissions are sufficient
- Using `--comprehensive` or `--scan-pods` flag

## Need Help?

- 📖 See [SARIF_OUTPUT.md](../docs/SARIF_OUTPUT.md) for detailed CI/CD integration guide
- 📖 See [USAGE_EXAMPLES.md](../docs/USAGE_EXAMPLES.md) for more usage patterns
- 🐛 Report issues at https://github.com/anthropics/kubectl-recon/issues
- 💬 Ask questions in Discussions

## Contributing

Have an example for another CI/CD platform? Please contribute!

1. Create the example file
2. Add entry to this README
3. Test it works
4. Submit a PR

Platforms we'd love examples for:
- CircleCI
- Travis CI
- Bamboo
- TeamCity
- Drone CI
- Azure DevOps (detailed example)
