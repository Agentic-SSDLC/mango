# Contributing to kubectl-recon

Thank you for your interest in contributing to kubectl-recon! This document provides guidelines and instructions for contributing.

## Code of Conduct

Be respectful, constructive, and professional in all interactions.

## How to Contribute

### Reporting Bugs

1. **Check existing issues** - Search to see if the bug has already been reported
2. **Create a new issue** with:
   - Clear, descriptive title
   - Steps to reproduce
   - Expected vs actual behavior
   - Your environment (Python version, kubectl version, OS)
   - Relevant logs or screenshots

### Suggesting Features

1. **Check existing issues** - Your feature might already be planned
2. **Create a feature request** with:
   - Clear use case description
   - Why this feature would be valuable
   - Proposed implementation (if you have ideas)

### Submitting Code

1. **Fork the repository**
2. **Create a feature branch**
   ```bash
   git checkout -b feature/your-feature-name
   ```

3. **Make your changes**
   - Follow the existing code style
   - Add tests if applicable
   - Update documentation as needed

4. **Test your changes**
   ```bash
   # Test basic functionality
   python3 kubectl-recon.py -n default --scan-pods --offline-only

   # Test SARIF output
   python3 kubectl-recon.py -n default --comprehensive --offline-only --format sarif -o test.sarif
   ```

5. **Commit your changes**
   ```bash
   git add .
   git commit -m "feat: add your feature description"
   ```

   Use conventional commit format:
   - `feat:` - New feature
   - `fix:` - Bug fix
   - `docs:` - Documentation changes
   - `refactor:` - Code refactoring
   - `test:` - Adding tests
   - `chore:` - Maintenance tasks

6. **Push and create a Pull Request**
   ```bash
   git push origin feature/your-feature-name
   ```

## Development Guidelines

### Code Style

- Follow PEP 8 style guidelines
- Use meaningful variable and function names
- Add docstrings to functions
- Keep functions focused and single-purpose
- Maximum line length: 120 characters

### Documentation

When adding or changing features:
1. Update relevant documentation in `docs/`
2. Update main `README.md` if needed
3. Add usage examples
4. Update the [docs/README.md](docs/README.md) index if adding new docs

### Security Checks to Add

If you're adding new security checks, ensure:
1. **Clear severity classification** (CRITICAL, HIGH, MEDIUM, LOW, INFO)
2. **Actionable remediation** - Tell users how to fix it
3. **Attack scenario** - Explain WHY it's dangerous
4. **SARIF rule** - Add corresponding rule in `convert_to_sarif()` function
5. **Documentation** - Update [POD_SECURITY_SCAN.md](docs/POD_SECURITY_SCAN.md)

Example structure:
```python
if security_issue_detected:
    findings["CRITICAL"].append(
        f"🚨 {pod_id}: Issue description - Impact explanation"
    )
```

### Testing Checklist

Before submitting a PR, test:
- [ ] Basic scan works: `--scan-pods --offline-only`
- [ ] Log scan works: `--scan-logs --offline-only`
- [ ] SARIF output valid: `--format sarif -o test.sarif`
- [ ] Recon mode works: `--recon`
- [ ] Verbose mode works: `--verbose`
- [ ] Full output works: `--full-output`
- [ ] Works with limited permissions
- [ ] Works with `-A` (all namespaces)

### Adding CI/CD Examples

If adding new CI/CD integration examples:
1. Add to `examples/` directory
2. Use descriptive filename (e.g., `gitlab-ci.yml`, `jenkins.groovy`)
3. Add comments explaining each step
4. Update [SARIF_OUTPUT.md](docs/SARIF_OUTPUT.md)

## Documentation Structure

```
kubectl-recon/
├── README.md                # Main entry point
├── CONTRIBUTING.md          # This file
├── LICENSE                  # License file
├── kubectl-recon.py        # Main script
├── docs/                    # Detailed documentation
│   ├── README.md            # Documentation index
│   ├── *.md                 # Feature guides
└── examples/                # Example configurations
    └── *.yml                # CI/CD workflow examples
```

## Pull Request Process

1. **Update documentation** - Ensure all docs reflect your changes
2. **Add examples** - Include usage examples for new features
3. **Update changelog** - Add entry describing your changes
4. **Request review** - Tag maintainers for review
5. **Address feedback** - Make requested changes
6. **Squash commits** - Before merge, squash into logical commits

## Feature Ideas We'd Love

- [ ] Additional security checks for pod security scanning
- [ ] Support for more CI/CD platforms (CircleCI, Travis, etc.)
- [ ] JSON output format option
- [ ] HTML report generation
- [ ] Baseline comparison (compare two scans)
- [ ] Custom check definitions (user-defined security rules)
- [ ] Integration with other security tools
- [ ] Kubernetes Events correlation with security issues
- [ ] Support for analyzing Helm charts before deployment
- [ ] CIS Kubernetes Benchmark checks

## Questions?

- Open an issue with the `question` label
- Check existing documentation in `docs/`
- Review closed issues for similar questions

## License

By contributing, you agree that your contributions will be licensed under the same license as the project (MIT License).

## Recognition

Contributors will be recognized in:
- GitHub contributors page
- Release notes for significant contributions
- README acknowledgments section (for major contributions)

Thank you for contributing to kubectl-recon! 🎉
