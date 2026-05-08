# kubectl-recon Project Structure

This document describes the organization of the kubectl-recon repository following Python best practices.

## Directory Layout

```
kubectl-recon/
├── README.md                      # Main documentation (start here!)
├── CONTRIBUTING.md                # Contribution guidelines
├── LICENSE                        # Project license
├── MANIFEST.in                    # Package distribution manifest
├── .gitignore                     # Git ignore patterns
├── .mcp.json                     # MCP server configuration
├── kubectl-recon.py              # Main CLI entry point
├── mcp_server.py                 # MCP server (16 tools for AI assistant integration)
│
├── docs/                          # Detailed documentation
│   ├── README.md                  # Documentation index
│   ├── USAGE_EXAMPLES.md          # Common workflows and patterns
│   ├── POD_SECURITY_SCAN.md       # Pod security checks reference
│   ├── OPERATOR_SCANNING.md       # Operator-aware scanning guide
│   ├── ACTIVE_RECON.md            # In-cluster active reconnaissance
│   ├── AGENTIC_TESTING.md         # Verification, attack paths, MCP workflows
│   ├── TARGET_BRIEF.md              # Penetration testing recon guide
│   ├── SARIF_OUTPUT.md            # CI/CD integration with SARIF
│   └── PERFORMANCE_OPTIMIZATION.md # Large cluster tuning
│
├── kubectl_recon/                 # Core package
│   ├── client.py                  # Cluster client (single subprocess patch point)
│   ├── constants.py               # SARIF rules, version, CLI name
│   ├── findings.py                # Finding details and explanations
│   ├── compliance.py              # NIST 800-53, FedRAMP, CIS, NSA/CISA mappings
│   ├── engagement.py              # Multi-session engagement state management
│   ├── evidence.py                # Structured evidence collection
│   ├── scanners/                  # Scanner modules (pods, rbac, network, operator, active, etc.)
│   ├── analysis/                  # Attack paths, hypotheses, behavior observation, verification
│   └── output/                    # Report formatters (markdown, SARIF, JSON)
│
├── tests/                         # Test suite (376 tests)
│   ├── mock_cluster.py            # Mock cluster fixtures (single patch point)
│   ├── test_*.py                  # Unit tests
│   └── integration/               # Integration tests (require live cluster)
│
└── examples/                      # CI/CD integration examples
    ├── README.md                  # Examples documentation
    ├── github-actions.yml         # GitHub Actions workflow
    ├── gitlab-ci.yml              # GitLab CI/CD pipeline
    └── ci-scan.sh                 # Generic bash script for any CI/CD
```

## File Descriptions

### Root Level

- **README.md** - Main project documentation with quick start, features, and examples
- **CONTRIBUTING.md** - Guidelines for contributing to the project
- **LICENSE** - MIT License (or your chosen license)
- **MANIFEST.in** - Specifies files to include in distribution packages
- **.gitignore** - Files and directories to ignore in git
- **.mcp.json** - Configuration for the MCP (Model Context Protocol) server
- **kubectl-recon.py** - The main executable script
- **mcp_server.py** - MCP server exposing 16 tools for AI assistant integration

### docs/

Detailed documentation organized by feature and use case. Each file focuses on a specific aspect:

- **README.md** - Documentation navigation and index
- **USAGE_EXAMPLES.md** - Real-world usage patterns and workflows
- **POD_SECURITY_SCAN.md** - Complete reference of 40+ pod security checks
- **TARGET_BRIEF.md** - Penetration testing reconnaissance guide
- **SARIF_OUTPUT.md** - SARIF format and CI/CD platform integration

### examples/

Ready-to-use CI/CD configuration files:

- **README.md** - Guide to using and customizing examples
- **github-actions.yml** - Complete GitHub Actions workflow
- **gitlab-ci.yml** - Complete GitLab CI/CD pipeline
- **ci-scan.sh** - Generic bash script for any CI/CD platform

## Documentation Organization Philosophy

### Why This Structure?

Following Python packaging best practices:
1. **Clean root** - Only essential files in root directory
2. **Centralized docs** - All documentation in `docs/` directory
3. **Practical examples** - Runnable examples in `examples/` directory
4. **Easy navigation** - Index files (README.md) in each directory
5. **Discoverable** - Clear file names indicating content

### Documentation Types

1. **Getting Started** (README.md)
   - Quick commands
   - Feature overview
   - Basic usage

2. **Feature Guides** (docs/)
   - Deep dives into specific features
   - Detailed explanations
   - Advanced usage

3. **Practical Examples** (examples/)
   - Copy-paste ready configurations
   - Real-world integrations
   - Platform-specific setups

## Navigation Tips

### For New Users

Start here:
1. [README.md](README.md) - Understand what the tool does
3. [docs/USAGE_EXAMPLES.md](docs/USAGE_EXAMPLES.md) - See practical examples

### For CI/CD Integration

Path:
1. [docs/SARIF_OUTPUT.md](docs/SARIF_OUTPUT.md) - Understand SARIF integration
2. [examples/](examples/) - Pick your platform's example
3. Copy, customize, commit!

### For Security Teams

Focus on:
1. [docs/POD_SECURITY_SCAN.md](docs/POD_SECURITY_SCAN.md) - What gets checked

### For Penetration Testers

Go to:
1. [docs/TARGET_BRIEF.md](docs/TARGET_BRIEF.md) - Recon guide with attack techniques
2. [docs/USAGE_EXAMPLES.md](docs/USAGE_EXAMPLES.md) - Practical workflows

## Updating Documentation

When adding features:

1. **Update main README.md** - If it's a user-facing feature
2. **Create/update guide in docs/** - For detailed documentation
3. **Add examples/** - If it's related to CI/CD integration
4. **Update docs/README.md** - Add to documentation index
5. **Update CONTRIBUTING.md** - If it changes contribution process

## Links Between Documents

Documentation uses relative links:

- **From root README to docs:**
  ```markdown
  [Guide](docs/GUIDE.md)
  ```

- **Between docs:**
  ```markdown
  [Other guide](OTHER_GUIDE.md)
  ```

- **From docs to root:**
  ```markdown
  [Main README](../README.md)
  ```

- **From docs to examples:**
  ```markdown
  [Examples](../examples/)
  ```

## Distribution

When packaging for distribution:

- `MANIFEST.in` ensures all docs and examples are included
- Users can access docs offline after installation
- Examples are available for copy/paste

## Best Practices

### DO:
- ✅ Keep root directory clean
- ✅ Use descriptive file names
- ✅ Include README in each directory
- ✅ Link between related documents
- ✅ Provide practical examples

### DON'T:
- ❌ Put backup files in version control
- ❌ Create deeply nested directories
- ❌ Duplicate content across files
- ❌ Break links when moving files
- ❌ Skip documentation for new features

## Contributing Documentation

See [CONTRIBUTING.md](CONTRIBUTING.md) for full guidelines.

Quick checklist:
- [ ] File in correct directory (docs/ or examples/)
- [ ] Added to relevant README.md index
- [ ] Links tested
- [ ] Examples tested
- [ ] Follows existing style

## Questions?

- 📖 Check [docs/README.md](docs/README.md) for documentation index
- 💬 Open an issue for questions
- 🤝 See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution help
