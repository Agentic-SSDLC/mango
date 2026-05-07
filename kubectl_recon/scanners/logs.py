"""Log scanning for leaked secrets and credentials."""

import concurrent.futures
import json
import random
import re
import subprocess
import sys

from kubectl_recon.config import load_custom_patterns
from kubectl_recon.constants import DEFAULT_LOG_PATTERNS, OC


def _scan_single_pod_logs(pod, compiled_patterns, log_tail):
    """
    Helper function to scan a single pod's logs. Used for parallel processing.
    Returns: (findings_list, pod_name, pod_ns) or None if no findings
    """
    meta = pod.get("metadata", {})
    pod_name = meta.get("name")
    pod_ns = meta.get("namespace")

    # Skip if pod is not running to avoid errors
    phase = pod.get("status", {}).get("phase")
    if phase != "Running":
        return None

    # Fetch logs (tail only to be efficient)
    try:
        log_cmd = [OC, "logs", pod_name, "-n", pod_ns, "--all-containers=true", f"--tail={log_tail}"]
        # Suppress stderr to keep output clean if a container fails
        log_output = subprocess.check_output(log_cmd, stderr=subprocess.DEVNULL, timeout=30).decode(
            "utf-8", errors="ignore"
        )

        # Check patterns
        pod_findings = set()
        for name, regex in compiled_patterns.items():
            if regex.search(log_output):
                pod_findings.add(name)

        if pod_findings:
            return (list(pod_findings), pod_name, pod_ns)
        return None

    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None


def scan_logs(
    namespace=None, all_namespaces=False, custom_patterns_file=None, log_tail=50, parallel_workers=10, max_pods=0
):
    """
    Offline Logic: Scans recent logs of all pods for sensitive regex patterns.
    Returns: (summary_string, list_of_checked_patterns, warning_message)
    """
    print(f"🕵️  Scanning pod logs for sensitive patterns (Tail: {log_tail} lines)...", file=sys.stderr)

    # 1. Compile Patterns
    patterns = DEFAULT_LOG_PATTERNS.copy()
    patterns.update(load_custom_patterns(custom_patterns_file))
    compiled_patterns = {name: re.compile(regex) for name, regex in patterns.items()}
    checked_patterns_list = list(patterns.keys())

    # 2. Get Pod List
    cmd = [OC, "get", "pods", "-o", "json"]
    if all_namespaces:
        cmd.append("--all-namespaces")
    elif namespace:
        cmd.extend(["-n", namespace])

    try:
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

        # Handle empty output
        if not output or not output.strip():
            warning = "⚠️  WARNING: Empty response when listing pods for log scanning."
            print(warning, file=sys.stderr)
            return "Error: Empty response from kubectl when listing pods.", checked_patterns_list, warning

        # Parse JSON with error handling
        try:
            pods = json.loads(output).get("items", [])
        except json.JSONDecodeError as json_err:
            warning = f"⚠️  WARNING: Invalid JSON response when listing pods: {json_err}"
            print(warning, file=sys.stderr)
            return "Error: Invalid JSON response from kubectl when listing pods.", checked_patterns_list, warning
    except subprocess.CalledProcessError as e:
        error_msg = e.stderr.decode("utf-8") if e.stderr else str(e)
        if "forbidden" in error_msg.lower() or "unauthorized" in error_msg.lower():
            warning = "⚠️  WARNING: Insufficient permissions to list pods for log scanning."
            print(warning, file=sys.stderr)
            return (
                "Error: Unable to list pods for log scanning (insufficient permissions).",
                checked_patterns_list,
                warning,
            )
        return "Error: Unable to list pods for log scanning.", checked_patterns_list, None

    # Apply sampling if max_pods is set
    total_pods = len(pods)
    if max_pods > 0 and total_pods > max_pods:
        print(f"📊 Sampling {max_pods} of {total_pods} pods (random selection)...", file=sys.stderr)
        pods = random.sample(pods, max_pods)

    # Filter to running pods only
    running_pods = [p for p in pods if p.get("status", {}).get("phase") == "Running"]

    if not running_pods:
        return "Log Scan Complete: No running pods found to scan.", checked_patterns_list, None

    print(f"⚡ Scanning {len(running_pods)} pods with {parallel_workers} parallel workers...", file=sys.stderr)

    # 3. Scan Logs in Parallel
    findings = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=parallel_workers) as executor:
        # Submit all pod scanning jobs
        future_to_pod = {
            executor.submit(_scan_single_pod_logs, pod, compiled_patterns, log_tail): pod for pod in running_pods
        }

        # Collect results as they complete
        completed = 0
        for future in concurrent.futures.as_completed(future_to_pod):
            completed += 1
            if completed % 10 == 0 or completed == len(running_pods):
                print(f"  Progress: {completed}/{len(running_pods)} pods scanned", file=sys.stderr)

            try:
                result = future.result()
                if result:
                    pod_findings, pod_name, pod_ns = result
                    findings.append(f"- Pod '{pod_ns}/{pod_name}': Matches {pod_findings}")
            except Exception:
                # Silently skip failed pods
                continue

    if not findings:
        return "Log Scan Complete: No sensitive patterns detected in recent logs.", checked_patterns_list, None

    summary = "--- OFFLINE LOG SECURITY SCAN ---\n"
    summary += "⚠️  WARNING: The following pods have logs matching sensitive regex patterns:\n"
    summary += "\n".join(findings)
    summary += "\n(Note: Raw log data was NOT sent to the AI. Only these metadata findings are included.)"

    return summary, checked_patterns_list, None
