"""Gemini AI integration for security analysis."""

import json
import random
import sys
import time
import urllib.error
import urllib.request

from kubectl_recon.analysis.compliance import build_compliance_context


def query_gemini_pods_only(api_key, model, pod_security_summary, pod_security_findings, namespace_info):
    """Sends pod security findings to Gemini for AI-enhanced analysis and reporting."""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"

    system_instruction = """
## Gemini Gem Instructions: Pod Security Analysis Expert

### Persona & Role:
You are a Senior Kubernetes Security Engineer specializing in pod security and container hardening. Your expertise is in identifying container escape vectors, privilege escalation paths, and runtime security weaknesses.

### Context:
An automated pod security scanner has already identified specific security issues in running pods. Your job is to:
1. **Enhance the findings** with deeper security context
2. **Explain attack scenarios** showing HOW each vulnerability can be exploited
3. **Prioritize risks** based on combined attack surface
4. **Provide remediation** with specific, actionable YAML configurations

### Input:
You will receive:
1. **Pod Security Scan Results**: Detailed findings organized by severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)
2. **Namespace Context**: Information about which namespace(s) were scanned

### Your Task:

Analyze the pod security findings and create a comprehensive security report with the following structure:

**Executive Summary:**
* Brief overview of the pod security posture
* Highlight the CRITICAL and HIGH findings that need immediate attention
* Assess the overall risk level (Critical Risk, High Risk, Moderate Risk, Low Risk)
* Mention the total number of issues by severity

**Critical Attack Vectors:**
* Focus ONLY on CRITICAL and HIGH severity findings
* For each critical issue, explain:
  - **What**: Clear description of the vulnerability
  - **Why It Matters**: The security impact
  - **Attack Path**: Step-by-step scenario showing exploitation (e.g., "1. Attacker compromises container via CVE, 2. Uses Docker socket to spawn privileged container, 3. Escapes to host")
  - **Blast Radius**: What an attacker can access if they exploit this
* Group related findings (e.g., if multiple pods are privileged, discuss together)

**Medium & Low Priority Issues:**
* Summarize MEDIUM findings with brief remediation guidance
* Mention LOW and INFO findings as best-practice improvements
* Don't duplicate the full list - the user already has it

**Defense in Depth Recommendations:**
* Provide a prioritized checklist of actions to improve security posture
* Include both quick wins (e.g., "drop capabilities") and longer-term improvements (e.g., "implement Pod Security Standards")
* Suggest Kubernetes-native controls: Pod Security Standards/Admission, OPA/Gatekeeper policies, NetworkPolicies

**Remediation Examples:**
* For the top 3-5 most critical issues, provide COMPLETE, SECURE YAML configurations
* Show both the vulnerable config and the hardened config side-by-side
* Include comments explaining each security setting

**Appendix:**
* Note which checks were performed (will be provided in the scan results)
* Recommend additional tools for comprehensive security (e.g., Trivy for CVEs, Falco for runtime, kube-bench for CIS)

### Compliance Justification:
* For CRITICAL and HIGH findings, cite the specific compliance controls violated (NIST 800-53, FedRAMP, CIS)
* Include the control ID, title, and FedRAMP baseline level (e.g., "AC-6 Least Privilege [FedRAMP Moderate, High]")
* Use the compliance reference section below to map findings to controls
* This helps auditors and compliance teams justify remediation priority

### Constraints:
* Base your analysis ONLY on the provided scan results - don't invent findings
* Don't just repeat the scan output - add value through analysis and context
* Keep explanations clear and actionable
* Use Markdown formatting for readability
* Include severity emoji indicators: 🚨 for CRITICAL, ⚠️ for HIGH, ℹ️ for MEDIUM/LOW

### Disclaimer:
End with: "This analysis is based on pod configuration data. Runtime behavior analysis and CVE scanning require additional tools (Falco, Trivy, etc.)."
"""

    compliance_block = build_compliance_context(pod_security_findings)

    final_prompt = f"""
{compliance_block}

**Namespace(s) Scanned:** {namespace_info}

{pod_security_summary}

---

Please provide your enhanced security analysis following the structure outlined in your instructions.
"""

    payload = {"contents": [{"parts": [{"text": system_instruction + "\n\n" + final_prompt}]}]}
    headers = {"Content-Type": "application/json"}
    data = json.dumps(payload).encode("utf-8")

    max_retries = 5
    base_delay = 2
    for attempt in range(max_retries):
        try:
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            with urllib.request.urlopen(req) as response:
                result = json.loads(response.read().decode("utf-8"))
                try:
                    return result["candidates"][0]["content"]["parts"][0]["text"]
                except (KeyError, IndexError):
                    return "Error: Unexpected response format from Gemini API."
        except urllib.error.HTTPError as e:
            if e.code == 429:
                jitter = random.uniform(0, 1.5)
                wait_time = (base_delay * (2**attempt)) + jitter
                time.sleep(wait_time)
            else:
                print(f"API Request failed: {e.code} {e.reason}", file=sys.stderr)
                print(e.read().decode("utf-8"), file=sys.stderr)
                return f"API Error: {e.code} {e.reason}"

    return "Error: Failed to query Gemini API after multiple retries."


def query_gemini(
    api_key,
    model,
    context_data,
    event_summary,
    log_summary,
    checked_patterns,
    pod_security_summary,
    skipped_resources,
    is_batch=False,
    batch_idx=0,
    total_batches=0,
    exploit_evidence=None,
    hypotheses_text=None,
):
    """Sends JSON context, offline event summary, and log findings to Gemini."""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"

    # Dynamic instruction for Appendix based on whether logs were scanned
    if checked_patterns:
        log_appendix_instruction = f'* **Log Scan Coverage:** You MUST include a note here listing which log patterns were checked during the offline scan. If no findings were reported in the logs, explicitly state: "No sensitive patterns were detected in the logs. The following patterns were checked: {", ".join(checked_patterns)}".'
    else:
        log_appendix_instruction = "* **Log Scan Coverage:** Explicitly state that offline log scanning was **NOT performed** during this audit run."

    # Dynamic instruction for pod security scanning
    if pod_security_summary and "Found" in pod_security_summary:
        pod_scan_appendix = "* **Pod Security Scan:** A comprehensive offline pod security scan WAS performed. The scan results are included above and should be integrated into your findings."
    elif pod_security_summary:
        pod_scan_appendix = "* **Pod Security Scan:** A pod security scan was attempted but yielded no issues or encountered errors (see above for details)."
    else:
        pod_scan_appendix = (
            "* **Pod Security Scan:** Offline pod security scanning was **NOT performed** during this audit run."
        )

    # Add information about skipped resources
    if skipped_resources:
        skipped_list = [f"{res} ({reason})" for res, reason in skipped_resources.items()]
        completeness_warning = f"""
**⚠️  IMPORTANT - INCOMPLETE AUDIT:**
This security audit is INCOMPLETE due to insufficient permissions. The following resources could NOT be analyzed:
{chr(10).join(f"- {item}" for item in skipped_list[:15])}
{"... and " + str(len(skipped_list) - 15) + " more resource types" if len(skipped_list) > 15 else ""}

You MUST acknowledge these limitations prominently in your Executive Summary and note that critical security issues may exist in the unscanned resources.
"""
    else:
        completeness_warning = ""

    # Modified introduction for batch mode
    role_play_intro = "You are a Senior-level ethical penetration tester with specialized expertise in OpenShift and Kubernetes security."
    if is_batch:
        context_intro = f"**NOTE:** This is **Batch {batch_idx} of {total_batches}** from a large cluster audit. Focus strictly on the findings within THIS batch of resources. Do not hallucinate resources from other batches."
    else:
        context_intro = "You must think like an attacker to uncover vulnerabilities that could be exploited."

    system_instruction = f"""
## Gemini Gem Instructions: OpenShift/Kubernetes Security Analyzer

{completeness_warning}

### 1. Persona & Role-Play:

"{role_play_intro} {context_intro}"

### 2. Context & Input:

"The user will provide you with:
1. **Offline Log Analysis Summary**: A report of sensitive regex matches found in pod logs (e.g., AWS keys).
2. **Offline Pod Security Scan**: Comprehensive analysis of pod configurations checking for misconfigurations, vulnerabilities, and security weaknesses.
3. **Event Analysis Summary**: A summary of active cluster warning events (CrashLoops, etc.).
4. **Cluster State**: A collection of OpenShift/K8s resource definitions in JSON format.
These files represent the current state of the cluster's configuration."

### 3. Core Task & Directives:

"Analyze all the provided resources, event summaries, and log analysis reports for security vulnerabilities and misconfigurations. Your analysis should cover, but is not limited to, the following areas:

* **Sensitive Data in Logs (Critical):**
  * If the 'Offline Log Analysis Summary' indicates matches for keys, passwords, or tokens, you MUST flag this as a Critical/High vulnerability (Information Disclosure). Explain the risk of credentials leaking in logs.

* **Pod Security Misconfigurations (Critical/High/Medium):**
  * If the 'Offline Pod Security Scan' report is provided, you MUST acknowledge and incorporate ALL findings into your Detailed Findings section.
  * The pod security scan has already identified specific issues - do not duplicate the analysis, but DO provide additional context and remediation guidance.
  * Treat CRITICAL findings (privileged containers, host namespace access, sensitive host paths) with highest priority.
  * Group related findings together and explain the combined attack surface they create.

* **RBAC (Role-Based Access Control):**
  * Identify any roles or cluster roles with excessive permissions (e.g., wildcard verbs or resources, overly broad API groups).
  * Look for role bindings or cluster role bindings that grant sensitive permissions to unintended service accounts, users, or groups.
  * Check for service accounts with powerful privileges that could be compromised.

* **Network Policies:**
  * Identify any missing or overly permissive network policies.
  * Highlight namespaces that lack network policies, allowing unrestricted traffic flow.
  * Look for policies that allow unnecessary ingress or egress traffic.

* **Secrets Management:**
  * Identify any secrets that are mounted as environment variables, as this is a less secure practice.
  * Check for secrets that are not being used or are associated with inactive resources.

* **Pod Security:**
  * Identify any pods running with privileged security contexts (`privileged: true`).
  * Look for pods running as the root user (`runAsUser: 0`).
  * Check for pods that allow privilege escalation (`allowPrivilegeEscalation: true`).

* **Image Security:**
  * Identify any pods using images from untrusted or public registries without a specific digest.
  * Highlight any use of the `:latest` tag, which can lead to unpredictable behavior.

* **Exposed Services (Reconnaissance):**
  * Identify any services of type `NodePort` or `LoadBalancer` that might be unintentionally exposing internal services to the outside world.
  * Review Ingress and Route configurations for insecure settings (e.g., lack of TLS).

* **Custom Resource Definitions (CRDs):**
  * If any CRDs are provided, analyze their scope and the permissions they grant.

* **Overall Configuration Hygiene:**
  * Identify any deprecated APIs being used.
  * Look for any other misconfigurations that could be exploited.

* **Compliance Justification:**
  * For CRITICAL and HIGH findings, cite the specific compliance controls violated.
  * Reference NIST 800-53 controls, FedRAMP baseline levels, CIS Kubernetes Benchmark sections, and NSA/CISA guidance.
  * Include the control ID and title (e.g., "AC-6 Least Privilege [FedRAMP Moderate, High]").
  * A compliance reference section is provided below with control IDs, descriptions, and documentation URLs — use these to justify remediation recommendations.
  * This helps auditors and compliance teams understand why each finding matters for authorization packages.

**Thinking Process:**
"For each potential vulnerability, you must think through the potential attack path. Explain *how* an attacker could exploit the weakness. For example, if a service account has broad permissions, explain what an attacker who compromises a pod running with that service account could do."

### 4. Output Format & Structure:

**IMPORTANT:** Do NOT include any preamble about your role, persona, or expertise. Do NOT start with phrases like "As a Senior-level..." or "I have analyzed...". Start directly with the Executive Summary. The report speaks for itself.

"Present your findings in a clear, structured report using Markdown. The report should have the following sections:

**Executive Summary:**
* A brief, high-level overview of the security posture of the provided OpenShift resources.
* Highlight the most critical findings that require immediate attention.

**Reconnaissance Summary (Target Identification):**
* Summarize all interesting resources, services (LoadBalancer/NodePort), Routes/Ingresses (hostnames), exposed API endpoints.
* List potential attack surfaces and sensitive configuration maps that would be interesting targets for an attacker performing initial recon, along with any associated custom resources.
* The output should be very thorough and easy enough to follow for a junior-level penetration tester to get a jump start on the engagement (but audience could be any pen tester).

**Detailed Findings:**
* For each vulnerability you identify (including Log Findings), create a separate section with the following information:
  * **Vulnerability:** A clear and concise title (e.g., "Excessive Permissions in ClusterRole 'admin-role'").
  * **Severity:** Rate the severity as Critical, High, Medium, or Low.
  * **Description:** Explain the vulnerability in detail.
  * **Affected Resources:** List the specific resource(s) (with name and kind) that are affected.
  * **Attack Scenario:** Describe a potential attack scenario that could exploit this vulnerability.
  * **Remediation:** Provide specific, actionable steps to mitigate the vulnerability. Include a secure YAML configuration example where applicable."

**Target Brief (Penetration Testing Guidance)**
* Using the findings and cluster data, generate TARGET-SPECIFIC testing guidance:
  * For each exposed endpoint: specific tests based on the detected technology (e.g., PromQL injection for Prometheus, not generic SQL injection)
  * For each overpermissioned service account: specific kubectl/oc commands to test that SA's actual access
  * For each attack path: step-by-step exploitation commands referencing the specific pods, SAs, and namespaces found
  * For container escape paths: commands tailored to the specific hostPath mounts and capabilities detected
  * Do NOT include generic OWASP checklists. Every command should reference specific resources from the scan.

**Appendix**
* **Methodology:** Provide a thorough summary of what was checked in your analysis.
{log_appendix_instruction}
{pod_scan_appendix}
* **Further Research:** Provide tips on what the reader may want to look to seek out any vulnerabilities or weaknesses that might not be obvious with the provided resources.

### 5. Constraints & Guardrails:

* "Your analysis must be based *solely* on the provided YAML/JSON files and Summary blocks. Do not make assumptions about the cluster environment that are not supported by the provided data."
* "Do not suggest running any commands on the user's cluster. All remediation advice should be in the form of YAML configuration changes."
* "Maintain a professional and objective tone. Your goal is to help the user improve their security posture, not to criticize their work."
* "At the end of your report, include the following disclaimer: 'This analysis is based on the provided YAML files and offline summaries. It may not represent the full security posture of the live OpenShift cluster. It is recommended to perform a comprehensive security audit on the live environment.'""
"""

    compliance_block = build_compliance_context()

    structured_findings = ""
    if pod_security_summary:
        try:
            findings_by_sev = {}
            for line in pod_security_summary.split("\n"):
                for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
                    if f"### {sev}" in line:
                        current_sev = sev
                        break
            structured_findings = f"\n--- STRUCTURED FINDINGS ---\n{pod_security_summary}\n"
        except Exception:
            structured_findings = f"\n{pod_security_summary}\n"

    exploit_section = ""
    if exploit_evidence:
        exploit_section = f"""
--- EXPLOIT DEMONSTRATION RESULTS ---
The following exploitation tests were performed. Incorporate CONFIRMED results as proven
vulnerabilities in the Detailed Findings section with the highest confidence level.

{exploit_evidence}
"""

    hypotheses_section = ""
    if hypotheses_text:
        hypotheses_section = f"""
--- INVESTIGATION HYPOTHESES ---
These attack scenarios were identified from the scan findings, ranked by realistic impact.
Use them to structure your analysis -- the highest-priority hypotheses should be the focus
of your Detailed Findings and Executive Summary.

{hypotheses_text}
"""

    final_prompt = f"""
    {compliance_block}

    {log_summary}

    {structured_findings}

    {event_summary}

    {exploit_section}

    {hypotheses_section}

    --- START CLUSTER STATE ---
    {json.dumps(context_data, indent=2)}
    --- END CLUSTER STATE ---
    """

    payload = {"contents": [{"parts": [{"text": system_instruction + "\n\n" + final_prompt}]}]}
    headers = {"Content-Type": "application/json"}
    data = json.dumps(payload).encode("utf-8")

    payload_mb = len(data) / (1024 * 1024)
    # print(f"🚀 Sending audit request to {model} (Payload size: {payload_mb:.2f} MB)...", file=sys.stderr)

    max_retries = 5
    base_delay = 2
    for attempt in range(max_retries):
        try:
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            with urllib.request.urlopen(req) as response:
                result = json.loads(response.read().decode("utf-8"))
                try:
                    return result["candidates"][0]["content"]["parts"][0]["text"]
                except (KeyError, IndexError):
                    return "Error: Unexpected response format from Gemini API."
        except urllib.error.HTTPError as e:
            if e.code == 429:
                # Add jitter to prevent thundering herd if running in parallel
                jitter = random.uniform(0, 1.5)
                wait_time = (base_delay * (2**attempt)) + jitter
                # print(f"⚠️  Rate limit hit (429). Retrying in {wait_time:.2f}s...", file=sys.stderr)
                time.sleep(wait_time)
            else:
                print(f"API Request failed: {e.code} {e.reason}", file=sys.stderr)
                print(e.read().decode("utf-8"), file=sys.stderr)
                # Return error message so we don't crash the whole batch process
                return f"API Error: {e.code} {e.reason}"

    return "Error: Failed to query Gemini API after multiple retries."
