# CLAUDE.md

Project instructions for AI assistants working on this codebase.

## Project

mango — AI-powered penetration testing tool for OpenShift/Kubernetes operators. Python package in `mango/`, CLI entry point `mango.py`, MCP server `mcp_server.py`.

## Git Workflow

- **Never push directly to main.** Always create a feature branch and merge via MR.
- Branch naming: `feature/`, `fix/`, `docs/`, `chore/` prefixes.
- Commit messages: imperative tense, concise first line, detail in body.
- Use `--remove-source-branch` on MR creation.
- Use `glab mr create` and `glab mr merge` for GitLab operations.

## Code Standards

- **Severity levels**: Critical, Important, Moderate, Low (Red Hat classification). Never use HIGH or MEDIUM.
- **Severity dict keys**: `"CRITICAL"`, `"IMPORTANT"`, `"MODERATE"`, `"LOW"`, `"INFO"`.
- **SARIF rules**: K8S-SEC-001 through K8S-SEC-101. New rules start at the next available number.
- **Linter**: `ruff check .` must pass before every commit. Use `ruff check --fix .` for auto-fixable issues.
- **Tests**: `python -m pytest tests/ --ignore=tests/integration -q` must pass before every commit.

## Adding New Features

When adding a new scanner or SARIF rule, update ALL of these:

1. `mango/constants.py` — SARIF_RULE_NAMES
2. `mango/findings.py` — FINDING_DETAILS (title, description, attack, remediation)
3. `mango/exploitability.py` — EXPLOITABILITY_MAP (perspectives, prerequisite, exploit_position, pentester_note)
4. `mango/compliance.py` — COMPLIANCE_MAP + _EXTRA_FRAMEWORKS (all 7 frameworks)
5. `mango/output/classify.py` — classify_finding() keyword matcher + SARIF_RULE_NAMES dict
6. Wire into CLI dispatch in `mango.py` (operator path, namespace path, namespace-batched path)
7. Tests following the testing pyramid (see docs/TESTING.md)

## Testing Pyramid

Follow docs/TESTING.md. For every new feature:

- **Unit test**: classify rule mapping in `tests/test_classify.py`
- **Component test**: scanner behavior against mock cluster with specific SARIF rule assertions (not just `isinstance`)
- **Negative test**: clean configs should not produce findings
- **Completeness test**: rule exists in SARIF_RULE_NAMES, FINDING_DETAILS, EXPLOITABILITY_MAP, COMPLIANCE_MAP

Bad test patterns to avoid:
- `assert isinstance(findings, dict)` — proves nothing
- `assert len(findings) >= 0` — always true
- Missing negative tests

## Architecture

- Scanners return `(summary_str, findings_dict, error)` where findings_dict has keys CRITICAL/IMPORTANT/MODERATE/LOW/INFO.
- `mango/client.py` wraps all oc/kubectl calls — use `get_json()`, `auth_can_i()`, `exec_in_pod()`, never raw subprocess.
- Mock cluster in `tests/mock_cluster.py` intercepts subprocess calls for offline testing.
- Compliance mappings: 7 frameworks (NIST 800-53, FedRAMP, CIS, NSA/CISA, PCI DSS 4.0, HIPAA, SOC 2).
- Exploitability: 5 attacker perspectives (external, tenant, api_user, compromised_pod, insider).

## CLI Aliases

| Alias | What it enables |
|-------|----------------|
| `--quick` | recon + target-brief + offline-only |
| `--full` | verify + attack-paths + active-recon + tenant-isolation + target-brief |
| `--exploit` | prove-exploit + test-persistence |
| `--auto-engage` | --full + --exploit + save-engagement |
| `--comprehensive` | --auto-engage + tenant-test + online-enrich |

## Cluster Authentication

Mango uses whatever `oc`/`kubectl` context is active — just being logged in is enough. No special kubeconfig setup needed.

The MCP tool `set_kubeconfig(path)` is **completely optional** — only use it to explicitly point to a different kubeconfig file at runtime. It does not modify any files and only affects the current session. By default, mango uses the standard oc/kubectl kubeconfig resolution (~/.kube/config or KUBECONFIG env var).

## Documentation

- Feature docs go in `docs/`. Update `docs/README.md` index when adding new docs.
- Demo scripts in `demo/`. Presenter notes in `demo/PRESENTER_NOTES.md`.
- Sample reports in `examples/sample-reports/`. Require live cluster to regenerate.
- Pentest guides: OPENSHIFT_PENTEST_GUIDE.md, ROSA_PENTEST_GUIDE.md, ARO_PENTEST_GUIDE.md.
