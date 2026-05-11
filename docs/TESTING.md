# Testing Strategy

mango follows the testing pyramid: many fast unit tests at the base, fewer component tests in the middle, and a small number of integration tests at the top that require a live cluster.

## Test Pyramid

```
         /  Integration  \      58 tests — live cluster + vuln operator
        /   (requires     \
       /     cluster)      \
      /                     \
     /   Component (mock)    \   344 tests — mock cluster, scanner behavior
    /                         \
   /   Output / Format         \   74 tests — markdown, SARIF, JSON rendering
  /                             \
 /   Infrastructure              \   81 tests — client, engagement, resources
/                                 \
/   Unit (pure logic)              \   146 tests — classify, enrichment, exploitability
```

**Total: 645+ tests** (integration tests excluded from CI — require live cluster)

## Test Levels

### Unit Tests (146)

Pure logic tests with no mocking or I/O. Test functions in isolation.

| File | Tests | What it covers |
|------|-------|---------------|
| `test_classify.py` | 44 | Finding classification — every SARIF rule ID maps correctly from finding text |
| `test_enrichment.py` | 21 | Kernel CVE version matching, GTFOBins lookup, OSV.dev failure handling |
| `test_exploitability.py` | 11 | Every rule has exploitability entry, valid perspectives/prerequisites |
| `test_config.py` | 18 | Config file loading, defaults, environment variable handling |
| `test_hypotheses.py` | 15 | Hypothesis generation from findings |
| `test_evidence.py` | 14 | Evidence collection, status tracking |
| `test_enhance.py` | 9 | Finding enhancement, fail-on policy |
| `test_attack_paths.py` | 6 | Attack path template matching |
| `test_constants.py` | 9 | SARIF rule name completeness |

**What makes a good unit test here:**
- Tests a single function with known inputs
- No subprocess calls, no file I/O
- Asserts specific output, not just types
- Fast — the full unit suite runs in <0.1s

### Component Tests (344)

Test scanner modules against a mock cluster. The `mock_cluster` fixture in `tests/mock_cluster.py` intercepts all `subprocess.check_output` calls and returns fixture data from `tests/fixtures/`.

| File | Tests | What it covers |
|------|-------|---------------|
| `test_scanners_mocked.py` | 53 | Full pipeline — pods, RBAC, network, SCC, compliance integration |
| `test_privesc.py` | 33 | Active recon privesc: GTFOBins enrichment, kernel CVE, capabilities |
| `test_persistence.py` | 30 | RBAC backdoors, webhook injection, subscription tampering, hostPath |
| `test_tenant.py` | 28 | SA isolation matrix, webhook scope, quotas, simulated attacker |
| `test_coverage_gaps.py` | 26 | Metadata, platform detection, engagement state |
| `test_advanced_checks.py` | 20 | CronJob, impersonation, OAuth, admission, token lifetime |
| `test_behavior.py` | 17 | Operator behavior observation, reconciliation |
| `test_operator_profile.py` | 17 | Purpose inference, data sensitivity, business impact |
| `test_dns_interception.py` | 16 | DNS squatting, short references, ConfigMap scanning |
| `test_exploit_demo.py` | 16 | Safe exploit demonstration, webhook testing |
| `test_rbac_extended.py` | 16 | Group bindings, ConfigMap secrets, finalizers |
| `test_service_mesh.py` | 15 | mTLS enforcement, authorization policies, sidecar injection |
| `test_control_plane.py` | 15 | Audit logging, ingress TLS, managed service attacks, run-level bypass |
| `test_multi_operator.py` | 12 | Cross-operator risks, shared namespaces, blast radius |
| `test_operator_exploit.py` | 11 | CRD schema exploitation, SA tracing, config injection |
| `test_external_connections.py` | 9 | Cloud service connection mapping |
| `test_external_surface.py` | 8 | Routes, Ingresses, NodePorts, cluster endpoints |
| `test_runlevel.py` | 8 | Run-level admission bypass, namespace escalation |

**What makes a good component test:**
- Uses the `mock_cluster` fixture (no real cluster needed)
- Asserts **specific SARIF rule IDs** appear in findings (e.g., `assert "K8S-SEC-084" in all_text`)
- Asserts **specific resource names** from fixtures appear (e.g., `assert "deployer-sa" in all_text`)
- Tests both positive cases (misconfiguration detected) and negative cases (clean config not flagged)
- Tests edge cases (empty namespace, exec failure, API timeout)

**Bad component test patterns to avoid:**
- `assert isinstance(findings, dict)` — proves nothing, any dict passes
- `assert len(findings) >= 0` — always true
- `assert True` — never fails
- Missing negative tests — only checking that findings exist, not that clean configs produce none

### Output / Format Tests (74)

Test report rendering — markdown structure, SARIF schema compliance, JSON output format.

| File | Tests | What it covers |
|------|-------|---------------|
| `test_markdown.py` | 36 | Report sections, finding detail rendering, compliance refs, exploitability |
| `test_sarif.py` | 12 | SARIF 2.1.0 schema, rule properties, severity mapping |
| `test_output.py` | 12 | JSON output, severity filtering |
| `test_compliance.py` | 7 | Compliance map completeness, framework coverage |
| `test_verify.py` | 7 | Verification status tagging |

### Infrastructure Tests (81)

Test the client wrapper, engagement state, and resource handling.

| File | Tests | What it covers |
|------|-------|---------------|
| `test_client.py` | 42 | `run()`, `get_json()`, `auth_can_i()`, `exec_in_pod()` — all client functions |
| `test_resources.py` | 21 | Resource collection, sanitization |
| `test_engagement.py` | 18 | State save/load, multi-session, finding dedup |

### Integration Tests (58)

Require a live cluster with the vulnerable test operator deployed. Not run in CI.

| File | Tests | What it covers |
|------|-------|---------------|
| `test_vuln_operator.py` | 37 | Full operator scan against live vuln-operator |
| `test_scanning.py` | 21 | Namespace scanning, format output, fail-on policy |

```bash
# Run integration tests (requires cluster + vuln operator)
./test-operator/deploy.sh
python -m pytest tests/integration -v
./test-operator/teardown.sh
```

## Running Tests

```bash
# All tests except integration (default, no cluster needed)
python -m pytest tests/ --ignore=tests/integration -v

# Quick run (parallel, less output)
python -m pytest tests/ --ignore=tests/integration -q

# Single test file
python -m pytest tests/test_enrichment.py -v

# Single test class
python -m pytest tests/test_tenant.py::TestSAIsolationMatrix -v

# With coverage
python -m pytest tests/ --ignore=tests/integration --cov=mango --cov-report=term-missing
```

## Mock Cluster

`tests/mock_cluster.py` provides a `mock_cluster` pytest fixture that intercepts all `subprocess.check_output` calls. It routes `oc`/`kubectl` commands to fixture data:

- `oc get pods -n vuln-operator -o json` → `tests/fixtures/vuln_operator_pods.json`
- `oc auth can-i create secrets` → `yes` (configurable per SA/namespace)
- `oc exec pod -- uname -r` → `5.15.0-1234.el8.x86_64` (vulnerable kernel for CVE testing)
- `oc exec pod -- find / -perm -4000` → `/usr/bin/find\n/usr/bin/vim` (GTFOBins-matchable)

Custom mocks for specific tests (e.g., service mesh, run-level) create their own `_mock_*` functions and use `unittest.mock.patch` directly.

## Adding Tests for New Features

When adding a new scanner or SARIF rule:

1. **Unit test** the classify rule in `test_classify.py`:
   ```python
   def test_new_rule(self):
       assert classify_finding("descriptive finding text") == "K8S-SEC-XXX"
   ```

2. **Component test** the scanner behavior in a dedicated test file:
   ```python
   def test_detects_misconfiguration(self, mock_cluster):
       _, findings, _ = scan_new_feature(namespace="vuln-operator")
       all_text = " ".join(f for sev in findings.values() for f in sev)
       assert "K8S-SEC-XXX" in all_text
       assert "specific_resource_name" in all_text
   ```

3. **Completeness test** — verify rule exists in all metadata:
   ```python
   def test_rule_defined(self):
       assert "K8S-SEC-XXX" in SARIF_RULE_NAMES
       assert "K8S-SEC-XXX" in FINDING_DETAILS
       assert "K8S-SEC-XXX" in EXPLOITABILITY_MAP
       assert "K8S-SEC-XXX" in COMPLIANCE_MAP
   ```

4. **Update mock_cluster.py** if the new scanner needs fixture data that doesn't exist yet.

## Linting

```bash
ruff check .          # Check
ruff check --fix .    # Auto-fix
```

All code must pass `ruff check` before merge. Configuration is in `pyproject.toml`.
