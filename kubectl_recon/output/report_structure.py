"""Canonical report structure — single source of truth for all output formats.

Both the Gemini prompt and MCP analysis framework import from here
so the report structure stays aligned across offline, AI, and agentic reports.
"""

REPORT_SECTIONS = [
    {
        "name": "Scope & Methodology",
        "audience": "all",
        "description": "What was tested, how it was tested, and what was NOT tested. Up front per PTES standard.",
    },
    {
        "name": "Executive Summary",
        "audience": "leadership",
        "description": "Overall risk level, business impact, severity distribution, and top findings. No jargon — written for non-technical stakeholders.",
    },
    {
        "name": "Detailed Findings",
        "audience": "engineering",
        "description": "Each finding with severity, affected resources, attack scenario, remediation guidance, YAML examples, and compliance references (CIS, NIST, FedRAMP).",
    },
    {
        "name": "Remediation Roadmap",
        "audience": "engineering",
        "description": "Findings reframed as prioritized fixes: Immediate (Critical), Short-Term (High), Medium-Term (hardening). Grouped by remediation theme.",
    },
    {
        "name": "Compliance Mapping",
        "audience": "compliance",
        "description": "Findings mapped to CIS Kubernetes Benchmark, NIST 800-53, FedRAMP, and NSA/CISA controls. Grouped by framework and control for audit readiness.",
    },
    {
        "name": "Attack Paths",
        "audience": "engineering",
        "description": "Multi-step exploitation sequences chaining individual findings into realistic attack scenarios.",
    },
    {
        "name": "Evidence Trail",
        "audience": "all",
        "description": "Timestamped audit trail of every verification, exploitation test, and persistence check performed.",
    },
]

REPORT_GUIDELINES = """## Report Structure & Quality Standards

Follow the PTES (Penetration Testing Execution Standard) report format:

### 1. Scope & Methodology (FIRST — not in appendix)
- State what was tested (namespaces, operators, checks performed)
- State what was NOT tested (CVE scanning, runtime monitoring, mTLS enforcement — requires external tools)
- Include platform details (OpenShift version, managed platform if applicable)

### 2. Executive Summary (for leadership — no jargon)
- Overall risk level (Critical/High/Moderate/Low) with one-sentence justification
- Business impact statement (e.g., "compromise gives access to customer databases")
- Severity distribution table
- Top 5 findings requiring immediate attention
- Confirmed vs potential findings ratio if verification was performed

### 3. Detailed Findings (for engineering)
- Each finding: severity, affected resources, attack scenario, remediation with YAML examples
- Compliance references inline (CIS, NIST 800-53, FedRAMP, NSA/CISA)
- Group related findings (e.g., all container escape vectors together)

### 4. Remediation Roadmap (for engineering — prioritized action plan)
- Immediate: Critical findings that enable full compromise
- Short-Term: High findings that enable escalation or data access
- Medium-Term: Hardening improvements (image pinning, resource limits, probes)
- Each item: what to fix, why, and reference to the finding

### 5. Compliance Mapping (for auditors and compliance teams)
- Group findings by compliance framework: CIS Kubernetes Benchmark, NIST 800-53, FedRAMP, NSA/CISA
- Show which controls are failing and at what severity
- Include control ID, description, and the specific findings that map to each
- This section enables direct audit evidence and compliance gap analysis

### 6. Attack Paths (for both audiences)
- Chain findings into realistic exploitation sequences
- Show entry point → escalation → impact for each path
- Include operator-specific chains (CR escalation, config injection)

### 7. Evidence Trail (for audit)
- Every test performed with timestamp, action, result, and status
- CONFIRMED / POTENTIAL / MITIGATED classification with evidence

### Quality Standards
- Every finding must have a specific remediation (not vague guidance)
- Include YAML before/after examples for configuration findings
- Use specific resource names (namespace/pod, SA names, CRD kinds)
- Frame risk in business terms, not just technical severity
- Document negative results — what was checked and found secure
"""


def format_guidelines_for_prompt():
    """Return the report guidelines formatted for inclusion in AI prompts."""
    return REPORT_GUIDELINES
