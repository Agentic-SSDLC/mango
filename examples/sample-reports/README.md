# Sample Reports

These reports were generated against the vulnerable test operator (`test-operator/`) on a live ROSA cluster to demonstrate every feature.

## Reports

| # | Report | Command | What it demonstrates |
|---|--------|---------|---------------------|
| 01 | Offline Operator Scan | `--operator vuln-operator --offline-only --format all` | Default scan across all operator namespaces with RBAC mapping, blast radius, all checks |
| 02 | Verified + Attack Paths | `--operator ... --verify --attack-paths --format all` | Runtime verification (CONFIRMED/POTENTIAL) and exploitation sequence chaining |
| 03 | Target Brief | `--operator ... --target-brief --format all` | Pentesting guidance with testing commands, engagement workflow appended to findings |
| 04 | Active Recon | `-n vuln-operator --active-recon --checks active --format all` | Ephemeral pod deployment: egress, metadata, cross-namespace, TLS probing |
| 05 | MCP Analyze (Agentic) | `analyze(operator_name='vuln-operator')` | Full JSON response Claude receives — findings, attack paths, compliance context, analysis framework |
| 06 | MCP Verify (Agentic) | `verify(findings_json=<critical findings>)` | Verification response — 3 CONFIRMED, 7 POTENTIAL from 10 critical findings |
| 07 | Gemini AI Report | `--operator ... --checks pods` | AI-generated security assessment with attack scenarios and remediation YAML |
| 08 | Namespace Verbose | `-n vuln-operator --verbose --verify --attack-paths --format all` | Single namespace scan with detailed explanations, compliance references, verification |

## Output Formats

Each report (where applicable) is generated in three formats:
- `.md` — human-readable markdown
- `.json` — structured JSON for programmatic consumption
- `.sarif` — SARIF 2.1.0 for CI/CD integration

## Regenerating

```bash
# Deploy the vulnerable operator first
./test-operator/deploy.sh

# Then run any report command from the table above
# Or regenerate all: see the commands in this README

# Clean up
./test-operator/teardown.sh
```

## Agentic Workflow Demo

The MCP reports (05, 06) show Claude's workflow:

1. **`analyze()`** returns structured findings with attack paths and compliance context
2. Claude reviews findings, identifies CRITICAL items
3. **`verify()`** confirms high-risk findings at runtime
4. Claude produces final report with CONFIRMED/POTENTIAL tags

This is the iterative agent loop described in `docs/AGENTIC_TESTING.md`.
