#!/usr/bin/env python3

import argparse
import concurrent.futures
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.request
import urllib.error
from collections import Counter

# Try to import PyYAML for YAML config support
try:
    import yaml

    HAS_YAML = True
except ImportError:
    HAS_YAML = False

# --- Configuration ---
DEFAULT_CONFIG_PATH = "~/.kubectl-gemini.yaml"
DEFAULT_MODEL = "gemini-2.5-pro"
ENV_API_KEY = "GEMINI_API_KEY"

# Default regex patterns to scan logs for
DEFAULT_LOG_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z-_]{35}",
    "Private Key Header": r"-----BEGIN [A-Z]+ PRIVATE KEY-----",
    "Generic Password/Token": r"(?i)(password|secret|token|api[_-]key|access[_-]key)\s*[:=]\s*[\w\-\.]+",
}

# Resources to explicitly ignore to save tokens (High volume, low security signal)
IGNORED_RESOURCES = ["events", "endpoints", "endpointslices", "componentstatuses", "apiservices"]

# Security-critical cluster resources to always check
CLUSTER_RESOURCES = [
    "nodes",
    "clusterroles",
    "clusterrolebindings",
    "validatingwebhookconfigurations",
    "mutatingwebhookconfigurations",
]


def load_config(config_path):
    """Loads configuration from a YAML or JSON file."""
    expanded_path = os.path.expanduser(config_path)
    if not os.path.exists(expanded_path):
        if config_path != DEFAULT_CONFIG_PATH:
            print(f"⚠️ Warning: Config file not found at {expanded_path}", file=sys.stderr)
        return {}

    _, ext = os.path.splitext(expanded_path)
    is_yaml = ext.lower() in [".yaml", ".yml"]

    try:
        with open(expanded_path, "r") as f:
            if is_yaml:
                if not HAS_YAML:
                    print(f"❌ Error: YAML config used but PyYAML not installed.", file=sys.stderr)
                    sys.exit(1)
                return yaml.safe_load(f) or {}
            else:
                return json.load(f)
    except Exception as e:
        print(f"⚠️ Warning: Error parsing config: {e}", file=sys.stderr)
        return {}


def get_api_key(config):
    """Retrieves API Key from environment variable or config file."""
    api_key = os.environ.get(ENV_API_KEY) or config.get("api_key")
    if not api_key:
        print(f"Error: API Key not found. Export {ENV_API_KEY} or set in config.", file=sys.stderr)
        sys.exit(1)
    return api_key


def load_custom_patterns(pattern_file):
    """Loads custom regex patterns from a file (one per line)."""
    patterns = {}
    if not pattern_file:
        return patterns

    try:
        with open(pattern_file, "r") as f:
            for i, line in enumerate(f):
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns[f"Custom Pattern #{i+1}"] = line
        print(f"✅ Loaded {len(patterns)} custom log patterns.", file=sys.stderr)
    except Exception as e:
        print(f"⚠️ Warning: Could not load pattern file: {e}", file=sys.stderr)

    return patterns


def scan_logs(namespace=None, all_namespaces=False, custom_patterns_file=None, log_tail=50):
    """
    Offline Logic: Scans recent logs of all pods for sensitive regex patterns.
    Returns: (summary_string, list_of_checked_patterns)
    """
    print(f"🕵️  Scanning pod logs for sensitive patterns (Tail: {log_tail} lines)...", file=sys.stderr)

    # 1. Compile Patterns
    patterns = DEFAULT_LOG_PATTERNS.copy()
    patterns.update(load_custom_patterns(custom_patterns_file))
    compiled_patterns = {name: re.compile(regex) for name, regex in patterns.items()}
    checked_patterns_list = list(patterns.keys())

    # 2. Get Pod List
    cmd = ["kubectl", "get", "pods", "-o", "json"]
    if all_namespaces:
        cmd.append("--all-namespaces")
    elif namespace:
        cmd.extend(["-n", namespace])

    try:
        output = subprocess.check_output(cmd)
        pods = json.loads(output).get("items", [])
    except subprocess.CalledProcessError:
        return "Error: Unable to list pods for log scanning.", checked_patterns_list

    findings = []

    # 3. Scan Logs
    for pod in pods:
        meta = pod.get("metadata", {})
        pod_name = meta.get("name")
        pod_ns = meta.get("namespace")

        # Skip if pod is not running to avoid errors
        phase = pod.get("status", {}).get("phase")
        if phase != "Running":
            continue

        # Fetch logs (tail only to be efficient)
        try:
            log_cmd = ["kubectl", "logs", pod_name, "-n", pod_ns, "--all-containers=true", f"--tail={log_tail}"]
            # Suppress stderr to keep output clean if a container fails
            log_output = subprocess.check_output(log_cmd, stderr=subprocess.DEVNULL).decode("utf-8", errors="ignore")

            # Check patterns
            pod_findings = set()
            for name, regex in compiled_patterns.items():
                if regex.search(log_output):
                    pod_findings.add(name)

            if pod_findings:
                findings.append(f"- Pod '{pod_ns}/{pod_name}': Matches {list(pod_findings)}")

        except subprocess.CalledProcessError:
            continue

    if not findings:
        return "Log Scan Complete: No sensitive patterns detected in recent logs.", checked_patterns_list

    summary = "--- OFFLINE LOG SECURITY SCAN ---\n"
    summary += "⚠️  WARNING: The following pods have logs matching sensitive regex patterns:\n"
    summary += "\n".join(findings)
    summary += "\n(Note: Raw log data was NOT sent to the AI. Only these metadata findings are included.)"

    return summary, checked_patterns_list


def get_event_summary(namespace=None, all_namespaces=False):
    """Offline Logic: Fetches 'Warning' type events and summarizes them."""
    print(f"⚡ Running offline analysis on cluster events...", file=sys.stderr)
    cmd = ["kubectl", "get", "events", "--field-selector", "type=Warning", "-o", "json"]
    if all_namespaces:
        cmd.append("--all-namespaces")
    elif namespace:
        cmd.extend(["-n", namespace])

    try:
        output = subprocess.check_output(cmd)
        items = json.loads(output).get("items", [])
    except subprocess.CalledProcessError:
        return "Unable to fetch events."

    if not items:
        return "No active 'Warning' events detected in the cluster."

    summary_stats = Counter()
    detailed_samples = []
    for item in items:
        reason = item.get("reason", "Unknown")
        obj = item.get("involvedObject", {})
        kind = obj.get("kind", "Unknown")
        name = obj.get("name", "Unknown")
        message = item.get("message", "")
        key = f"{reason} on {kind}"
        summary_stats[key] += 1
        if len(detailed_samples) < 10:
            detailed_samples.append(f"- [{reason}] {kind}/{name}: {message}")

    summary_text = "--- OFFLINE EVENT ANALYSIS (WARNINGS ONLY) ---\n"
    summary_text += "The following active errors were detected by the script pre-processor:\n"
    for key, count in summary_stats.most_common(5):
        summary_text += f"- {key}: {count} occurrences\n"
    summary_text += "\nRecent Sample Messages:\n" + "\n".join(list(set(detailed_samples)))
    return summary_text


def get_namespaced_resources(namespace=None, all_namespaces=False):
    """Discover and fetch namespaced API resources."""
    scope_msg = "ALL namespaces" if all_namespaces else f"namespace '{namespace}'"
    print(f"🔍 Discovering namespaced API resources in {scope_msg}...", file=sys.stderr)
    try:
        cmd = ["kubectl", "api-resources", "--verbs=list", "--namespaced", "-o", "name"]
        output = subprocess.check_output(cmd).decode("utf-8")
        resource_types = [line.strip() for line in output.splitlines() if line.strip()]
        resource_types = [r for r in resource_types if r not in IGNORED_RESOURCES]
    except subprocess.CalledProcessError as e:
        print(f"Error listing api-resources: {e}", file=sys.stderr)
        sys.exit(1)

    joined_resources = ",".join(resource_types)
    print(f"📦 Fetching namespaced resource data...", file=sys.stderr)
    try:
        cmd = ["kubectl", "get", joined_resources, "-o", "json", "--ignore-not-found"]
        if all_namespaces:
            cmd.append("--all-namespaces")
        else:
            cmd.extend(["-n", namespace])
        output = subprocess.check_output(cmd)
        return json.loads(output).get("items", [])
    except subprocess.CalledProcessError as e:
        print(f"Error fetching resources: {e}", file=sys.stderr)
        sys.exit(1)


def get_cluster_resources(related_namespace=None):
    """Fetches cluster-scoped resources with smart RBAC filtering."""
    print(f"🌐 Fetching cluster-scoped security resources...", file=sys.stderr)
    joined_resources = ",".join(CLUSTER_RESOURCES)
    try:
        cmd = ["kubectl", "get", joined_resources, "-o", "json", "--ignore-not-found"]
        output = subprocess.check_output(cmd)
        items = json.loads(output).get("items", [])
    except subprocess.CalledProcessError:
        return []

    if not related_namespace:
        return items

    print(f"🕵️  Filtering for cluster resources related to namespace '{related_namespace}'...", file=sys.stderr)
    filtered_items = []
    relevant_roles = set()
    for item in items:
        kind = item.get("kind")
        if kind == "ClusterRoleBinding":
            subjects = item.get("subjects", [])
            if any(s.get("namespace") == related_namespace for s in subjects):
                filtered_items.append(item)
                relevant_roles.add(item.get("roleRef", {}).get("name"))
        elif kind in ["Node", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"]:
            filtered_items.append(item)
    for item in items:
        if item.get("kind") == "ClusterRole" and item.get("metadata", {}).get("name") in relevant_roles:
            filtered_items.append(item)
    return filtered_items


def sanitize_data(items):
    """Clean up Kubernetes JSON to reduce tokens and redact secrets."""
    cleaned_items = []
    print(f"🧹 Sanitizing, redacting, and pruning {len(items)} resources...", file=sys.stderr)
    for item in items:
        kind = item.get("kind", "")
        metadata = item.get("metadata", {})

        # REDACT SECRETS
        if kind == "Secret":
            if "data" in item:
                item["data"] = {k: "<REDACTED>" for k in item["data"]}
            if "stringData" in item:
                item["stringData"] = {k: "<REDACTED>" for k in item["stringData"]}

        # Remove Noisy Metadata
        if "managedFields" in metadata:
            del metadata["managedFields"]
        if "annotations" in metadata:
            keys_to_remove = [k for k in metadata["annotations"] if "last-applied-configuration" in k]
            for k in keys_to_remove:
                del metadata["annotations"][k]

        # Prune Status
        if "status" in item and kind not in ["Pod", "Node"]:
            del item["status"]

        # Strip Node Status
        if kind == "Node" and "status" in item:
            keep_status = {}
            for field in ["capacity", "allocatable", "conditions", "addresses", "nodeInfo"]:
                if field in item["status"]:
                    keep_status[field] = item["status"][field]
            item["status"] = keep_status

        # Truncate ConfigMaps
        if kind == "ConfigMap" and "data" in item:
            for k, v in item["data"].items():
                if len(v) > 500:
                    item["data"][k] = v[:500] + "... <TRUNCATED>"

        cleaned_items.append(item)
    return cleaned_items


def query_gemini(
    api_key,
    model,
    context_data,
    event_summary,
    log_summary,
    checked_patterns,
    is_batch=False,
    batch_idx=0,
    total_batches=0,
):
    """Sends JSON context, offline event summary, and log findings to Gemini."""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"

    # Dynamic instruction for Appendix based on whether logs were scanned
    if checked_patterns:
        log_appendix_instruction = f'* **Log Scan Coverage:** You MUST include a note here listing which log patterns were checked during the offline scan. If no findings were reported in the logs, explicitly state: "No sensitive patterns were detected in the logs. The following patterns were checked: {", ".join(checked_patterns)}".'
    else:
        log_appendix_instruction = "* **Log Scan Coverage:** Explicitly state that offline log scanning was **NOT performed** during this audit run."

    # Modified introduction for batch mode
    role_play_intro = "You are a Senior-level ethical penetration tester with specialized expertise in Kubernetes and OpenShift security."
    if is_batch:
        context_intro = f"**NOTE:** This is **Batch {batch_idx} of {total_batches}** from a large cluster audit. Focus strictly on the findings within THIS batch of resources. Do not hallucinate resources from other batches."
    else:
        context_intro = "You must think like an attacker to uncover vulnerabilities that could be exploited."

    system_instruction = f"""
## Gemini Gem Instructions: OpenShift/Kubernetes Security Analyzer

### 1. Persona & Role-Play:

"{role_play_intro} {context_intro}"

### 2. Context & Input:

"The user will provide you with:
1. **Offline Log Analysis Summary**: A report of sensitive regex matches found in pod logs (e.g., AWS keys).
2. **Event Analysis Summary**: A summary of active cluster warning events (CrashLoops, etc.).
3. **Cluster State**: A collection of OpenShift/K8s resource definitions in JSON format.
These files represent the current state of the cluster's configuration."

### 3. Core Task & Directives:

"Analyze all the provided resources, event summaries, and log analysis reports for security vulnerabilities and misconfigurations. Your analysis should cover, but is not limited to, the following areas:

* **Sensitive Data in Logs (Critical):**
  * If the 'Offline Log Analysis Summary' indicates matches for keys, passwords, or tokens, you MUST flag this as a Critical/High vulnerability (Information Disclosure). Explain the risk of credentials leaking in logs.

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

**Thinking Process:**
"For each potential vulnerability, you must think through the potential attack path. Explain *how* an attacker could exploit the weakness. For example, if a service account has broad permissions, explain what an attacker who compromises a pod running with that service account could do."

### 4. Output Format & Structure:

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

**Appendix**
* **Methodology:** Provide a thorough summary of what was checked in your analysis.
{log_appendix_instruction}
* **Further Research:** Provide tips on what the reader may want to look to seek out any vulnerabilities or weaknesses that might not be obvious with the provided resources.

### 5. Constraints & Guardrails:

* "Your analysis must be based *solely* on the provided YAML/JSON files and Summary blocks. Do not make assumptions about the cluster environment that are not supported by the provided data."
* "Do not suggest running any commands on the user's cluster. All remediation advice should be in the form of YAML configuration changes."
* "Maintain a professional and objective tone. Your goal is to help the user improve their security posture, not to criticize their work."
* "At the end of your report, include the following disclaimer: 'This analysis is based on the provided YAML files and offline summaries. It may not represent the full security posture of the live OpenShift cluster. It is recommended to perform a comprehensive security audit on the live environment.'""
"""

    final_prompt = f"""
    {log_summary}

    {event_summary}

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


def main():
    parser = argparse.ArgumentParser(description="Perform a security audit on a K8s/OpenShift namespace.")
    parser.add_argument("-n", "--namespace", help="The namespace to audit.", default="default")
    parser.add_argument("-A", "--all-namespaces", action="store_true", help="Audit resources in all namespaces.")
    parser.add_argument("--no-cluster-scope", action="store_true", help="Do not fetch cluster-scoped resources.")
    parser.add_argument(
        "--scan-logs", action="store_true", help="Enable offline scanning of pod logs for sensitive patterns."
    )
    parser.add_argument("--log-patterns", help="Path to a file containing custom regex patterns for log scanning.")
    parser.add_argument(
        "--log-tail", type=int, default=50, help="Number of lines to scan from the end of each log (default: 50)."
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=0,
        help="Split analysis into chunks of N resources (recommended for full cluster scans). Default: 0 (disabled).",
    )
    parser.add_argument(
        "--concurrency", type=int, default=3, help="Number of concurrent batches to process (default: 3)."
    )
    parser.add_argument("-o", "--output", help="Save the report to a specific file path.")
    parser.add_argument("--model", help=f"Gemini model to use.")
    parser.add_argument(
        "--config", help=f"Path to configuration file (default: {DEFAULT_CONFIG_PATH})", default=DEFAULT_CONFIG_PATH
    )

    args = parser.parse_args()

    config = load_config(args.config)
    model = args.model or config.get("model") or DEFAULT_MODEL
    api_key = get_api_key(config)

    # 1. Run Offline Analysis
    event_summary = get_event_summary(
        namespace=args.namespace if not args.all_namespaces else None, all_namespaces=args.all_namespaces
    )

    log_summary = ""
    checked_patterns = []
    if args.scan_logs:
        log_summary, checked_patterns = scan_logs(
            namespace=args.namespace if not args.all_namespaces else None,
            all_namespaces=args.all_namespaces,
            custom_patterns_file=args.log_patterns,
            log_tail=args.log_tail,
        )

    # 2. Gather Resources
    all_resources = []
    ns_items = get_namespaced_resources(
        namespace=args.namespace if not args.all_namespaces else None, all_namespaces=args.all_namespaces
    )
    all_resources.extend(ns_items)

    if not args.no_cluster_scope:
        target_ns = args.namespace if not args.all_namespaces else None
        cluster_items = get_cluster_resources(related_namespace=target_ns)
        all_resources.extend(cluster_items)

    # 3. Sanitize
    cleaned_data = sanitize_data(all_resources)

    if not cleaned_data and "No active 'Warning'" in event_summary and not log_summary:
        print(f"No resources found. Aborting.", file=sys.stderr)
        sys.exit(0)

    # 4. Query AI (Batching Logic)
    # Default batch size for full cluster if not specified
    batch_size = args.batch_size
    if args.all_namespaces and batch_size == 0:
        batch_size = 50  # Safe default for -A
        print(f"ℹ️  Full cluster scan detected. Auto-enabling batch mode (Size: {batch_size}).", file=sys.stderr)

    full_report = ""

    if batch_size > 0 and len(cleaned_data) > batch_size:
        # BATCH MODE
        total_batches = (len(cleaned_data) + batch_size - 1) // batch_size
        print(
            f"📦 Processing {len(cleaned_data)} resources in {total_batches} batches with {args.concurrency} concurrent workers...",
            file=sys.stderr,
        )

        # Create Batches
        batches = []
        for i in range(0, len(cleaned_data), batch_size):
            current_batch_num = (i // batch_size) + 1
            batch_items = cleaned_data[i : i + batch_size]
            batches.append((current_batch_num, batch_items))

        # Execute Concurrently
        results = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as executor:
            future_to_batch = {
                executor.submit(
                    query_gemini,
                    api_key,
                    model,
                    b_items,
                    event_summary,
                    log_summary,
                    checked_patterns,
                    True,
                    b_idx,
                    total_batches,
                ): b_idx
                for b_idx, b_items in batches
            }

            print(f"🚀 Launched batches. Waiting for results...", file=sys.stderr)

            for future in concurrent.futures.as_completed(future_to_batch):
                b_idx = future_to_batch[future]
                try:
                    response = future.result()
                    results[b_idx] = response
                    print(f"✅ Batch {b_idx}/{total_batches} completed.", file=sys.stderr)
                except Exception as exc:
                    print(f"❌ Batch {b_idx} failed: {exc}", file=sys.stderr)
                    results[b_idx] = f"Error in Batch {b_idx}: {exc}"

        # Assemble report in order
        for i in range(1, total_batches + 1):
            full_report += f"\n\n# 📦 BATCH {i} REPORT\n\n" + results.get(i, "No data returned.")

    else:
        # SINGLE MODE
        full_report = query_gemini(api_key, model, cleaned_data, event_summary, log_summary, checked_patterns)

    if args.output:
        try:
            with open(args.output, "w") as f:
                f.write(full_report)
            print(f"\n✅ Report saved to: {args.output}")
        except IOError as e:
            print(f"\n❌ Error saving file: {e}", file=sys.stderr)
            print(full_report)
    else:
        print("\n--- Gemini Security Audit & Recon Report ---\n")
        print(full_report)


if __name__ == "__main__":
    main()
