# kubectl-recon Documentation

Comprehensive documentation for kubectl-recon — OpenShift/Kubernetes security scanner for pentesters, security auditors, and DevSecOps teams.

## Getting Started

- [Main README](../README.md) - Overview, quick start, and basic usage
- [Usage Examples](USAGE_EXAMPLES.md) - Common workflows and usage patterns

## Feature Guides

### Scanning

- [Pod Security Scan](POD_SECURITY_SCAN.md) - 40+ pod security checks explained
- [Recon Mode](RECON_MODE.md) - Penetration testing reconnaissance
- [Verbose Mode](VERBOSE_MODE_EXAMPLE.md) - Enhanced offline reporting with compliance context
- [Agentic Testing](AGENTIC_TESTING.md) - Verification, attack paths, iterative workflows, MCP tools

### Output & Integration

- [SARIF Output](SARIF_OUTPUT.md) - CI/CD integration with GitHub, GitLab, Azure DevOps
- [Output Truncation](OUTPUT_TRUNCATION.md) - Understanding and controlling output
- [Example Workflows](../examples/) - Ready-to-use CI/CD configurations

### Performance

- [Performance Optimization](PERFORMANCE_OPTIMIZATION.md) - Tuning for large cluster scans

## Quick Reference

```bash
# Default scan (all checks, AI analysis if API key set)
oc recon -n production -o report --format all

# Offline (no AI)
oc recon -n production --offline-only -o report --format all

# Operator scanning
oc recon --operator cluster-monitoring-operator --offline-only

# Active recon (deploys ephemeral pod)
oc recon -n production --active-recon --offline-only

# Specific checks only
oc recon -n production --checks pods,rbac --offline-only

# Pipeline gate
oc recon -n production --offline-only --fail-on CRITICAL
```

## Additional Resources

- [OpenShift Security Best Practices](https://docs.openshift.com/container-platform/latest/security/index.html)
- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [RBAC Documentation](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [SARIF Specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
