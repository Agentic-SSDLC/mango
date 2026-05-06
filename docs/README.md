# kubectl-recon Documentation

Comprehensive documentation for kubectl-recon - Lightning-fast Kubernetes security scanner for pentesters and security teams.

## Getting Started

- [Main README](../README.md) - Overview, quick start, and basic usage
- [What Gets Analyzed](WHAT_GETS_ANALYZED.md) - Detailed breakdown of what each mode analyzes
- [Usage Examples](USAGE_EXAMPLES.md) - Common workflows and usage patterns

## Feature Guides

### Analysis Modes

- [Modes Comparison](MODES_COMPARISON.md) - Complete comparison of all analysis modes
- [Pods-Only Mode](PODS_ONLY_EXAMPLE.md) - AI-enhanced pod security analysis
- [Recon Mode](RECON_MODE.md) - Penetration testing reconnaissance
- [Verbose Mode](VERBOSE_MODE_EXAMPLE.md) - Enhanced offline reporting

### Security Scanning

- [Pod Security Scan](POD_SECURITY_SCAN.md) - 40+ pod security checks explained
- [Output Truncation](OUTPUT_TRUNCATION.md) - Understanding and controlling output
- [Performance Optimization](PERFORMANCE_OPTIMIZATION.md) - Optimizing large cluster scans
- [Smart Defaults](SMART_DEFAULTS_EXAMPLE.md) - Auto-optimization examples

### CI/CD Integration

- [SARIF Output](SARIF_OUTPUT.md) - CI/CD integration with GitHub, GitLab, Azure DevOps
- [Example Workflows](../examples/) - Ready-to-use CI/CD configurations

## Quick Navigation by Use Case

### I want to...

**...audit my Kubernetes cluster quickly**
→ See [Quick Start](../README.md#tldr---quick-commands)

**...integrate with GitHub Actions**
→ See [SARIF Output - GitHub Actions](SARIF_OUTPUT.md#github-actions)

**...understand what gets scanned**
→ See [What Gets Analyzed](WHAT_GETS_ANALYZED.md)

**...run penetration tests**
→ See [Recon Mode](RECON_MODE.md)

**...use in CI/CD without API costs**
→ See [Usage Examples - CI/CD](USAGE_EXAMPLES.md#ci-cd-integration)

**...get detailed security insights**
→ See [Verbose Mode](VERBOSE_MODE_EXAMPLE.md)

**...compare different scan modes**
→ See [Modes Comparison](MODES_COMPARISON.md)

**...scan a large cluster (100+ pods)**
→ See [Performance Optimization](PERFORMANCE_OPTIMIZATION.md)

## Documentation Organization

```
kubectl-recon/
├── README.md                    # Main documentation (start here!)
├── kubectl-recon.py            # Main script
├── docs/                        # Detailed documentation
│   ├── README.md                # This file
│   ├── WHAT_GETS_ANALYZED.md    # Analysis breakdown
│   ├── MODES_COMPARISON.md      # Mode comparison guide
│   ├── USAGE_EXAMPLES.md        # Usage patterns
│   ├── POD_SECURITY_SCAN.md     # Pod scanning details
│   ├── PODS_ONLY_EXAMPLE.md     # Pods-only mode guide
│   ├── RECON_MODE.md            # Recon mode guide
│   ├── VERBOSE_MODE_EXAMPLE.md  # Verbose mode guide
│   ├── OUTPUT_TRUNCATION.md     # Output control
│   └── SARIF_OUTPUT.md          # CI/CD integration
└── examples/                    # Example configurations
    └── github-actions.yml       # GitHub Actions workflow
```

## Quick Reference

### Command Cheat Sheet

```bash
# ⭐ EASIEST: Full cluster scan (auto-optimized)
kubectl recon -A -o cluster-scan.md

# Single namespace comprehensive audit (AI)
kubectl recon -n production --comprehensive -o audit.md

# Pod security only (AI, faster)
kubectl recon -n production --pods-only

# Offline scan (no AI, free)
kubectl recon -n production --comprehensive --offline-only --verbose

# CI/CD integration (SARIF)
kubectl recon -n production --comprehensive --offline-only --format sarif -o results.sarif

# Penetration testing recon
kubectl recon -n production --recon
```

### Mode Decision Tree

```
Do you have an API key?
├─ No → Use --offline-only or --recon
└─ Yes
   ├─ Need RBAC/NetworkPolicy analysis?
   │  ├─ Yes → Use full audit (--comprehensive)
   │  └─ No → Use --pods-only
   └─ For CI/CD?
      └─ Use --offline-only --format sarif
```

## Contributing

Found an issue or have a suggestion? Please:
1. Check existing [issues](https://github.com/anthropics/kubectl-recon/issues)
2. Create a new issue with details
3. For documentation improvements, submit a PR

## Additional Resources

- [Kubernetes Security Best Practices](https://kubernetes.io/docs/concepts/security/overview/)
- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [RBAC Documentation](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [SARIF Specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
