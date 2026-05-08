# kubectl-recon Demo -- Presenter Notes

## Demo Options

### Live Presentation
```bash
./demo/demo.sh           # Interactive -- pauses between sections
./demo/demo.sh --auto    # Auto-advance (for recording screen)
```

### Record Individual Demos
```bash
./demo/record.sh              # Record all 8 demos as .cast files
./demo/record.sh agentic      # Record just the agentic pentesting demo
./demo/record.sh --gif         # Record all + convert to GIFs
```

### Playback
```bash
asciinema play demo/recordings/05-agentic.cast
```

## Before the Demo

```bash
# 1. Login to cluster
oc login ...

# 2. Deploy vulnerable operator
./test-operator/deploy.sh

# 3. Set Gemini key (for AI section)
export GEMINI_API_KEY=your-key-here

# 4. Install recording tools (optional)
pip install asciinema
brew install agg  # or: cargo install agg
```

**Fallback:** Pre-generated sample reports in `examples/sample-reports/`.

---

## Recordings & Documentation Map

| Recording | Duration | Doc Page | Key Message |
|-----------|----------|----------|-------------|
| `00-highlight` | ~15s | README.md | First impression -- the tool in action |
| `01-operator-scan` | ~30s | docs/OPERATOR_SCANNING.md | Auto-discovers scope, maps RBAC |
| `02-report` | ~30s | docs/SARIF_OUTPUT.md | Audit-ready reports with compliance refs |
| `03-active-recon` | ~40s | docs/ACTIVE_RECON.md | Real exploitability testing |
| `04-ai-report` | ~30s | docs/AGENTIC_TESTING.md | Pentest-quality AI deliverable |
| `05-agentic` | ~45s | docs/AGENTIC_TESTING.md | **The showstopper** -- agentic loop |
| `06-pipeline` | ~20s | docs/USAGE_EXAMPLES.md | CI/CD gating with exit codes |
| `07-target-brief` | ~20s | docs/TARGET_BRIEF.md | Pentester-ready testing commands |

---

## Section Talking Points

### 1. Deploy Vulnerable Operator
- "We built a deliberately misconfigured operator -- every bad practice we check for"
- "Two namespaces: operator here, workloads there -- tests cross-namespace detection"
- Management: "This simulates what we find in real assessments"

### 2. Discover & Scan the Operator
- "Point it at an operator name -- it discovers everything automatically"
- "Found 2 namespaces, mapped the RBAC graph, ran 46 checks -- one command"
- **Key moment:** The findings count -- "50+ findings across pods, RBAC, network, SCC"

### 3. Structured Report
- **Key moment:** Operator access map with markdown tables -- blast radius is CRITICAL
- **Key moment:** Executive summary that characterizes posture, not just counts
- "Every finding: description, attack scenario, remediation YAML, compliance refs"
- Compliance: "NIST 800-53 controls with FedRAMP baseline levels on every finding"

### 4. Active Reconnaissance
- "Deploys an ephemeral pod inside the cluster to test REAL exploitability"
- "11 checks: 8 baseline (metadata, SA token, egress, kubelet, cross-namespace, TLS, plaintext, ports) + 3 operator-specific"
- **Key moment:** "Not theoretical -- these are real network requests"
- "This is what turns POTENTIAL findings into CONFIRMED findings"

### 5. Operator Exploitation Analysis
- "Beyond config scanning -- the tool analyzes CRD schemas for fields that enable privilege escalation"
- "Traces the chain: low-privilege workload SA -> CR creation -> operator reconciles -> privileged pod"
- **Key moment:** CRD schema analysis output showing exploitable fields (privileged, image, hostPath)
- "test_operator_escalation finds the vectors. prove_exploit demonstrates them safely with evidence."
- "This is the difference between 'this SA has too many permissions' and 'here's exactly how to get cluster-admin'"

### 6. AI-Enhanced Report (Gemini)
- "Same scan data, but Gemini 2.5 Pro writes a pentest deliverable"
- "Names specific pods, writes attack scenarios using actual resource names"
- **Key moment:** Compare AI executive summary with offline version
- Compliance: "Cites specific NIST control IDs with FedRAMP baseline levels"

### 7. Agentic Pentesting with Claude (THE SHOWSTOPPER)
- "This is what makes this tool different from anything else out there"
- "Claude acts as the pentester -- 15 MCP tools at its disposal"
- "It decides what to verify, runs active recon when it sees network risks"
- "The final report has CONFIRMED findings with evidence -- maximum credibility"
- "New: test_operator_escalation and prove_exploit -- Claude can demonstrate exploitation chains with evidence"
- **The pitch:** "One command to Claude: 'Analyze vuln-operator.' It does the rest."
- **If live demo possible:** Run it in Claude Code and show the iterative process

### 8. Pipeline Integration
- "Exit code 2 = CRITICAL findings found = deployment blocked"
- "SARIF for security dashboards, JSON for automation, markdown for humans"
- Management: "This gates deployments -- no CRITICAL findings, no deploy"
- "Runs offline -- no API keys in CI/CD"

### 9. Target Brief
- "Specific endpoints, specific SAs, specific commands -- not generic checklists"
- "A junior pentester can start an engagement from this output alone"

---

## The Pitch (for management audience)

> "We built a tool that automates the tedious part of operator security assessments.
> A pentester points it at an operator, and it maps the blast radius, finds
> misconfigurations, tests exploitability from inside the cluster, and produces
> an audit-ready report with FedRAMP compliance mapping.
>
> With Claude Code integration, the AI iterates like a senior pentester --
> verifying findings, running active recon, and producing a report that's
> indistinguishable from a manual assessment. What used to take days takes minutes."

---

## Anticipated Questions

**Q: How does this compare to Falco/Trivy/kube-bench?**
A: Complementary. Trivy = CVE scanning. Falco = runtime monitoring. kube-bench = CIS node benchmarks. kubectl-recon = live cluster state analysis + operator blast radius + AI-enhanced pentest reports. Use them together.

**Q: Does it need cluster-admin?**
A: No. Works with namespace-level RBAC and gracefully degrades. Tells you what it couldn't access.

**Q: What about sensitive data -- does it send secrets to AI?**
A: Secrets are redacted (replaced with `<REDACTED>`) before any AI processing. Log content is never sent -- only pattern match metadata.

**Q: Can it run air-gapped?**
A: Yes. `--offline-only` = zero external connectivity. All 46 checks, structured reports, SARIF/JSON.

**Q: How long does a full scan take?**
A: Offline: 5-15s. AI-enhanced: 30-60s. Active recon: 60-90s.

**Q: Is this FedRAMP-ready for audit evidence?**
A: Every finding maps to NIST 800-53 controls with FedRAMP baseline levels. SARIF output for dashboards. Scan metadata and methodology included.
