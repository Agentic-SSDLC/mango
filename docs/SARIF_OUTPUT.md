# SARIF Output for CI/CD Integration

kubectl-recon can output security findings in **SARIF format** (Static Analysis Results Interchange Format), making it easy to integrate with CI/CD platforms like GitHub, GitLab, Azure DevOps, and more.

## What is SARIF?

SARIF (Static Analysis Results Interchange Format) is a standard JSON format for static analysis tool results. It's supported by:

- ✅ **GitHub Code Scanning** - Security alerts in PRs and Security tab
- ✅ **GitLab SAST** - Security dashboard and MR widgets
- ✅ **Azure DevOps** - Build pipeline results
- ✅ **VS Code Extensions** - In-editor security warnings
- ✅ **Many other tools** - CodeQL, Semgrep, SonarQube, etc.

## Usage

### Basic SARIF Output

```bash
# Generate SARIF report
kubectl recon -n production --scan-pods --offline-only --format sarif -o results.sarif
```

### All Formats at Once (Recommended for CI/CD)

```bash
# Generate Markdown, SARIF, and JSON in a single run
kubectl recon -n production --comprehensive --offline-only --format all -o results
# Produces: results.md, results.sarif, results.json
```

### Both Markdown and SARIF

```bash
# Generate SARIF report only
kubectl recon -n production --comprehensive --offline-only --format sarif -o results.sarif
```

**Important:** SARIF output requires:
- `--format sarif` (or `--format all` for all formats)
- `-o` to specify the output file path
- Recommended: `--comprehensive` to include pod and log scanning
- Recommended: `--format all -o basename` for CI/CD (produces .md, .sarif, and .json)

### Comprehensive Scan

```bash
# Scan everything and output to SARIF
kubectl recon -n production --comprehensive --offline-only --format sarif -o results.sarif
```

This will:
1. Scan pod security (40+ checks)
2. Scan logs for secrets
3. Output findings in SARIF format
4. Save to `results.sarif`

## CI/CD Integration Examples

### GitHub Actions

Create `.github/workflows/k8s-security.yml`:

```yaml
name: Kubernetes Security Scan

on:
  pull_request:
    branches: [ main ]
  push:
    branches: [ main ]
  schedule:
    - cron: '0 0 * * 0'  # Weekly

jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write  # Required for uploading SARIF
      contents: read

    steps:
      - uses: actions/checkout@v4

      - name: Set up kubectl
        uses: azure/setup-kubectl@v3

      - name: Configure kubectl context
        run: |
          echo "${{ secrets.KUBECONFIG }}" > kubeconfig
          export KUBECONFIG=kubeconfig

      - name: Install kubectl-recon
        run: |
          curl -O https://raw.githubusercontent.com/yourrepo/kubectl-recon.py
          chmod +x kubectl-recon.py

      - name: Run security scan
        run: |
          python3 kubectl-recon.py \
            -n production \
            --comprehensive \
            --offline-only \
            --format sarif \
            -o results.sarif
        continue-on-error: true  # Don't fail the build

      - name: Upload SARIF to GitHub
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
          category: kubernetes-security

      - name: Upload SARIF as artifact
        uses: actions/upload-artifact@v4
        with:
          name: sarif-results
          path: results.sarif
```

**Result:** Security findings appear in:
- Pull Request "Security" tab
- Repository "Security" → "Code scanning" tab
- PR comments for new issues

### GitLab CI/CD

Create `.gitlab-ci.yml`:

```yaml
k8s-security-scan:
  stage: test
  image: python:3.11
  script:
    - curl -O https://raw.githubusercontent.com/yourrepo/kubectl-recon.py
    - chmod +x kubectl-recon.py
    - |
      python3 kubectl-recon.py \
        -n production \
        --comprehensive \
        --offline-only \
        --format sarif \
        -o gl-sast-report.json
  artifacts:
    reports:
      sast: gl-sast-report.json
    paths:
      - gl-sast-report.json
    expire_in: 1 week
  allow_failure: true
```

**Result:** Security findings appear in:
- Merge Request "Security" widget
- Security Dashboard
- Vulnerability Report

### Azure DevOps

Create `azure-pipelines.yml`:

```yaml
trigger:
  branches:
    include:
      - main

pool:
  vmImage: 'ubuntu-latest'

steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: '3.11'

  - script: |
      curl -O https://raw.githubusercontent.com/yourrepo/kubectl-recon.py
      chmod +x kubectl-recon.py
    displayName: 'Install kubectl-recon'

  - script: |
      python3 kubectl-recon.py \
        -n production \
        --comprehensive \
        --offline-only \
        --format sarif \
        -o results.sarif
    displayName: 'Run Kubernetes Security Scan'
    continueOnError: true

  - task: PublishBuildArtifacts@1
    inputs:
      pathToPublish: 'results.sarif'
      artifactName: 'CodeAnalysisLogs'
    displayName: 'Publish SARIF Results'
```

### Jenkins

```groovy
pipeline {
    agent any

    stages {
        stage('K8s Security Scan') {
            steps {
                script {
                    sh '''
                        curl -O https://raw.githubusercontent.com/yourrepo/kubectl-recon.py
                        chmod +x kubectl-recon.py
                        python3 kubectl-recon.py \
                            -n production \
                            --comprehensive \
                            --offline-only \
                            --format sarif \
                            -o results.sarif || true
                    '''

                    // Archive the SARIF file
                    archiveArtifacts artifacts: 'results.sarif', fingerprint: true

                    // Optionally fail build if critical issues found
                    def sarif = readJSON file: 'results.sarif'
                    def criticalCount = sarif.runs[0].results.count { it.level == 'error' }
                    if (criticalCount > 0) {
                        echo "WARNING: Found ${criticalCount} critical security issues!"
                        // Uncomment to fail build:
                        // error("Critical security issues detected!")
                    }
                }
            }
        }
    }
}
```

## SARIF File Structure

Example output:

```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "kubectl-recon",
          "version": "1.0.0",
          "rules": [
            {
              "id": "K8S-SEC-001",
              "name": "PrivilegedContainer",
              "shortDescription": {
                "text": "Privileged Container Detected"
              },
              "fullDescription": {
                "text": "Container runs with privileged flag..."
              },
              "help": {
                "text": "Remove privileged: true from container securityContext..."
              },
              "defaultConfiguration": {
                "level": "error"
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "K8S-SEC-001",
          "level": "error",
          "message": {
            "text": "PRIVILEGED container - Has full access to host devices"
          },
          "locations": [
            {
              "logicalLocations": [
                {
                  "name": "production/monitoring",
                  "fullyQualifiedName": "production/monitoring/prometheus",
                  "kind": "resource"
                }
              ]
            }
          ],
          "properties": {
            "namespace": "production",
            "pod": "monitoring",
            "container": "prometheus",
            "severity": "CRITICAL"
          }
        }
      ]
    }
  ]
}
```

## Supported Security Checks

kubectl-recon maps its security findings to these SARIF rule IDs:

| Rule ID | Name | Description | Severity |
|---------|------|-------------|----------|
| K8S-SEC-001 | PrivilegedContainer | Container runs privileged | Error |
| K8S-SEC-002 | HostNetworkAccess | Pod uses host network | Error |
| K8S-SEC-003 | HostPIDAccess | Pod accesses host PID namespace | Error |
| K8S-SEC-004 | RunningAsRoot | Container runs as root (UID 0) | Error |
| K8S-SEC-005 | PrivilegeEscalation | Privilege escalation allowed | Error |
| K8S-SEC-006 | SensitiveHostPath | Mounts sensitive host path | Error |
| K8S-SEC-007 | LatestTag | Uses :latest image tag | Error |
| K8S-SEC-008 | NoResourceLimits | Missing resource limits | Warning |
| K8S-SEC-009 | SecretInEnvVar | Secret in environment variable | Warning |
| K8S-SEC-010 | LogSecretExposure | Secrets detected in logs | Error |

## Advanced Usage

### Multiple Namespaces

```bash
# Scan all namespaces
kubectl recon -A --comprehensive --offline-only --format sarif -o cluster-scan.sarif
```

### Fail Build on Critical Issues

```bash
#!/bin/bash
# ci-scan.sh

# Run scan
kubectl recon -n production --comprehensive --offline-only --format sarif -o results.sarif

# Check for critical (error level) findings
ERRORS=$(jq '[.runs[0].results[] | select(.level=="error")] | length' results.sarif)

if [ "$ERRORS" -gt 0 ]; then
    echo "❌ Found $ERRORS critical security issues!"
    jq '.runs[0].results[] | select(.level=="error")' results.sarif
    exit 1
else
    echo "✅ No critical issues found"
    exit 0
fi
```

### Filter by Severity

```bash
# Generate SARIF
kubectl recon -n prod --comprehensive --offline-only --format sarif -o results.sarif

# Extract only errors (CRITICAL/HIGH)
jq '.runs[0].results[] | select(.level=="error")' results.sarif

# Extract only warnings (MEDIUM)
jq '.runs[0].results[] | select(.level=="warning")' results.sarif

# Count findings by severity
jq '[.runs[0].results | group_by(.level) | .[] | {level: .[0].level, count: length}]' results.sarif
```

### Generate Markdown Report from SARIF

```bash
#!/bin/bash
# sarif-to-markdown.sh

SARIF_FILE="results.sarif"

echo "# Security Scan Results"
echo ""
echo "**Date:** $(date)"
echo ""

# Count by severity
ERRORS=$(jq '[.runs[0].results[] | select(.level=="error")] | length' $SARIF_FILE)
WARNINGS=$(jq '[.runs[0].results[] | select(.level=="warning")] | length' $SARIF_FILE)
NOTES=$(jq '[.runs[0].results[] | select(.level=="note")] | length' $SARIF_FILE)

echo "## Summary"
echo "- 🚨 Critical/High: $ERRORS"
echo "- ⚠️  Medium: $WARNINGS"
echo "- ℹ️  Low: $NOTES"
echo ""

# List all errors
if [ "$ERRORS" -gt 0 ]; then
    echo "## Critical/High Issues"
    jq -r '.runs[0].results[] | select(.level=="error") | "- **\(.ruleId)**: \(.message.text) (\(.locations[0].logicalLocations[0].name))"' $SARIF_FILE
    echo ""
fi
```

## Viewing SARIF Files

### Online Viewers

- **Microsoft SARIF Viewer**: https://microsoft.github.io/sarif-web-component/
- Upload your `.sarif` file to visualize findings

### Command Line

```bash
# Pretty print with jq
jq . results.sarif

# List all findings
jq '.runs[0].results[] | {rule: .ruleId, severity: .level, message: .message.text, location: .locations[0].logicalLocations[0].name}' results.sarif

# Count by rule
jq '[.runs[0].results | group_by(.ruleId) | .[] | {rule: .[0].ruleId, count: length}]' results.sarif
```

### VS Code Extension

Install the **SARIF Viewer** extension:
1. Open VS Code
2. Install "SARIF Viewer" extension
3. Open `.sarif` file
4. See annotated results with descriptions

## Comparison with Other Formats

| Format | File Size | Human Readable | Machine Parseable | CI/CD Integration |
|--------|-----------|----------------|-------------------|-------------------|
| **SARIF** | Medium | ⚠️ JSON (not easily) | ✅ Excellent | ✅ Native support |
| **Markdown** | Small | ✅ Very readable | ⚠️ Regex parsing | ❌ No native support |
| **JSON** | Medium | ❌ Not readable | ✅ Easy to parse | ⚠️ Custom integration |
| **Plain Text** | Small | ✅ Readable | ❌ Hard to parse | ❌ No native support |

## Best Practices

### 1. Use in CI/CD Pipelines

```bash
# Always use --offline-only for CI/CD (fast, no API key)
kubectl recon -n prod --comprehensive --offline-only --format sarif -o results.sarif
```

### 2. Version Control SARIF Files

```bash
# Add to .gitignore
echo "*.sarif" >> .gitignore

# But keep baseline
git add baseline-security.sarif
```

### 3. Trend Tracking

```bash
# Weekly scan with date
DATE=$(date +%Y%m%d)
kubectl recon -n prod --comprehensive --offline-only --format sarif -o "scans/scan-${DATE}.sarif"

# Compare week over week
jq '.runs[0].results | length' scans/scan-20240101.sarif  # 45 issues
jq '.runs[0].results | length' scans/scan-20240108.sarif  # 38 issues (improvement!)
```

### 4. Set Quality Gates

```yaml
# GitHub Actions quality gate
- name: Check critical issues
  run: |
    CRITICAL=$(jq '[.runs[0].results[] | select(.level=="error")] | length' results.sarif)
    if [ "$CRITICAL" -gt 0 ]; then
      echo "::error::Found $CRITICAL critical security issues"
      exit 1
    fi
```

## Troubleshooting

**Q: SARIF file is empty or has no results**
```bash
# Make sure you're scanning pods
kubectl recon -n prod --scan-pods --offline-only --format sarif -o results.sarif

# Or use --comprehensive
kubectl recon -n prod --comprehensive --offline-only --format sarif -o results.sarif
```

**Q: GitHub not showing security alerts**
```yaml
# Make sure you have correct permissions in workflow
permissions:
  security-events: write  # Required!
  contents: read
```

**Q: SARIF file validation errors**
```bash
# Validate SARIF schema
npm install -g @microsoft/sarif-multitool
sarif validate results.sarif
```

**Q: Want both SARIF and Markdown?**
```bash
# Generate all formats at once (recommended)
kubectl recon -n prod --comprehensive --offline-only --format all -o results
# Produces: results.md, results.sarif, results.json
```

## Example Workflow: Complete CI/CD Integration

```bash
#!/bin/bash
# complete-k8s-security-check.sh

set -e

NAMESPACE="production"
DATE=$(date +%Y%m%d-%H%M%S)

echo "🔍 Running Kubernetes security scan..."

# 1. Generate SARIF for CI/CD
kubectl recon -n $NAMESPACE --comprehensive --offline-only --format sarif -o results.sarif
echo "✅ SARIF report generated"

# 2. Generate human-readable report
kubectl recon -n $NAMESPACE --comprehensive --offline-only --verbose -o report-${DATE}.md
echo "✅ Markdown report generated"

# 3. Check for blockers
CRITICAL=$(jq '[.runs[0].results[] | select(.properties.severity=="CRITICAL")] | length' results.sarif)

if [ "$CRITICAL" -gt 0 ]; then
    echo ""
    echo "❌ BLOCKING: Found $CRITICAL CRITICAL security issues!"
    echo ""
    echo "Critical issues:"
    jq -r '.runs[0].results[] | select(.properties.severity=="CRITICAL") | "  - \(.message.text) (\(.locations[0].logicalLocations[0].name))"' results.sarif
    echo ""
    echo "See report-${DATE}.md for details"
    exit 1
fi

echo ""
echo "✅ Security scan passed!"
echo "   Total findings: $(jq '.runs[0].results | length' results.sarif)"
echo "   Report saved: report-${DATE}.md"
```

## Resources

- [SARIF Specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
- [GitHub Code Scanning Documentation](https://docs.github.com/en/code-security/code-scanning)
- [GitLab SAST Documentation](https://docs.gitlab.com/ee/user/application_security/sast/)
- [Microsoft SARIF SDK](https://github.com/microsoft/sarif-sdk)
- [SARIF Tutorials](https://github.com/microsoft/sarif-tutorials)
