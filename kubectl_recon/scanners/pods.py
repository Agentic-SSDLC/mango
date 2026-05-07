"""Pod security scanning — 40+ configuration checks."""

import re
import sys
import random
import json
import subprocess
from kubectl_recon.constants import OC, DANGEROUS_CAPABILITIES, SENSITIVE_HOST_PATHS, UNTRUSTED_REGISTRIES


def scan_pod_security(namespace=None, all_namespaces=False, full_output=False, max_pods=0, pods_cache=None):
    """
    Offline Logic: Performs comprehensive security analysis on running pods.
    Checks for misconfigurations, vulnerabilities, and security weaknesses.

    Args:
        namespace: Target namespace (None for current context)
        all_namespaces: Scan all namespaces
        full_output: If True, show all findings without truncation
        max_pods: Maximum pods to scan (0=unlimited). Random sampling if exceeded.
        pods_cache: Pre-fetched pod list to avoid duplicate kubectl calls

    Returns: (summary_string, detailed_findings_dict, warning_message)
    """
    print(f"🔒 Running comprehensive pod security scan...", file=sys.stderr)

    # Use cached pods if available, otherwise fetch
    if pods_cache is not None:
        pods = pods_cache
    else:
        # Get all pods
        cmd = [OC, "get", "pods", "-o", "json"]
        if all_namespaces:
            cmd.append("--all-namespaces")
        elif namespace:
            cmd.extend(["-n", namespace])

        try:
            output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

            if not output or not output.strip():
                warning = "⚠️  WARNING: Empty response when listing pods for security scan."
                print(warning, file=sys.stderr)
                return "Error: Empty response from kubectl when listing pods.", {}, warning

            try:
                pods = json.loads(output).get("items", [])
            except json.JSONDecodeError as json_err:
                warning = f"⚠️  WARNING: Invalid JSON response when listing pods: {json_err}"
                print(warning, file=sys.stderr)
                return "Error: Invalid JSON response from kubectl when listing pods.", {}, warning
        except subprocess.CalledProcessError as e:
            error_msg = e.stderr.decode("utf-8") if e.stderr else str(e)
            if "forbidden" in error_msg.lower() or "unauthorized" in error_msg.lower():
                warning = "⚠️  WARNING: Insufficient permissions to list pods for security scanning."
                print(warning, file=sys.stderr)
                return "Error: Unable to list pods for security scanning (insufficient permissions).", {}, warning
            return "Error: Unable to list pods for security scanning.", {}, None

    if not pods:
        return "No pods found to scan.", {}, None

    # Apply sampling if max_pods is set
    total_pods_original = len(pods)
    if max_pods > 0 and len(pods) > max_pods:
        print(f"📊 Sampling {max_pods} of {len(pods)} pods (random selection)...", file=sys.stderr)
        pods = random.sample(pods, max_pods)

    # Security findings organized by severity
    findings = {
        "CRITICAL": [],
        "HIGH": [],
        "MEDIUM": [],
        "LOW": [],
        "INFO": [],
    }

    total_pods = len(pods)
    scanned_pods = 0

    for pod in pods:
        meta = pod.get("metadata", {})
        pod_name = meta.get("name")
        pod_ns = meta.get("namespace", namespace or "default")
        pod_id = f"{pod_ns}/{pod_name}"

        spec = pod.get("spec", {})
        status = pod.get("status", {})

        # Skip non-running pods for some checks
        phase = status.get("phase")
        if phase not in ["Running", "Pending"]:
            continue

        scanned_pods += 1

        # --- SECURITY CONTEXT CHECKS ---

        # Check pod-level security context
        pod_security_context = spec.get("securityContext", {})

        # Check for host namespace usage
        if spec.get("hostNetwork"):
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: Uses HOST NETWORK - Pod can access host's network stack and sniff traffic"
            )

        if spec.get("hostPID"):
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: Uses HOST PID namespace - Can see and kill processes on the host"
            )

        if spec.get("hostIPC"):
            findings["HIGH"].append(
                f"⚠️  {pod_id}: Uses HOST IPC namespace - Can access shared memory on the host"
            )

        # Check containers
        containers = spec.get("containers", []) + spec.get("initContainers", [])

        for container in containers:
            container_name = container.get("name", "unknown")
            container_id = f"{pod_id}[{container_name}]"

            # Get container security context
            container_sec_ctx = container.get("securityContext", {})

            # CRITICAL: Privileged containers
            if container_sec_ctx.get("privileged"):
                findings["CRITICAL"].append(
                    f"🚨 {container_id}: PRIVILEGED container - Has full access to host devices and can break container isolation"
                )

            # CRITICAL: Running as root (UID 0)
            run_as_user = container_sec_ctx.get("runAsUser")
            if run_as_user == 0:
                findings["HIGH"].append(
                    f"⚠️  {container_id}: Running as ROOT (UID 0) - Compromise could lead to container escape"
                )
            elif run_as_user is None and not pod_security_context.get("runAsUser"):
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: No runAsUser specified - May default to root"
                )

            # HIGH: Privilege escalation allowed
            allow_priv_esc = container_sec_ctx.get("allowPrivilegeEscalation")
            if allow_priv_esc is True:
                findings["HIGH"].append(
                    f"⚠️  {container_id}: Privilege escalation ALLOWED - Process can gain more privileges than parent"
                )
            elif allow_priv_esc is None:
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: allowPrivilegeEscalation not set - Defaults to true if running as root"
                )

            # Check for read-only root filesystem
            if not container_sec_ctx.get("readOnlyRootFilesystem"):
                findings["LOW"].append(
                    f"ℹ️  {container_id}: Root filesystem is WRITABLE - Increases attack surface"
                )

            # Check capabilities
            capabilities = container_sec_ctx.get("capabilities", {})
            added_caps = capabilities.get("add", [])
            dropped_caps = capabilities.get("drop", [])

            # Check for dangerous capabilities
            for cap in added_caps:
                if cap in DANGEROUS_CAPABILITIES:
                    findings["CRITICAL"].append(
                        f"🚨 {container_id}: Dangerous capability '{cap}' added - Grants excessive privileges"
                    )
                elif cap == "ALL":
                    findings["CRITICAL"].append(
                        f"🚨 {container_id}: ALL capabilities added - Essentially privileged"
                    )

            # Check if capabilities are dropped
            if "ALL" not in dropped_caps:
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: Capabilities not dropped - Consider dropping ALL and adding only required ones"
                )

            # --- IMAGE SECURITY CHECKS ---

            image = container.get("image", "")

            # Check for :latest tag
            if image.endswith(":latest") or ":" not in image.split("/")[-1]:
                findings["HIGH"].append(
                    f"⚠️  {container_id}: Using ':latest' or untagged image '{image}' - Unpredictable and irreproducible deployments"
                )

            # Check for image digest
            if "@sha256:" not in image:
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: Image '{image}' not pinned by digest - Tags can be overwritten"
                )

            # Check for untrusted registries
            for registry in UNTRUSTED_REGISTRIES:
                if image.startswith(registry) or image.startswith(f"//{registry}"):
                    findings["MEDIUM"].append(
                        f"⚠️  {container_id}: Using public registry '{registry}' - Consider using private/trusted registry"
                    )
                    break

            # --- IMAGE PULL POLICY CHECK ---

            pull_policy = container.get("imagePullPolicy", "")
            has_digest = "@sha256:" in image
            has_mutable_tag = image.endswith(":latest") or ":" not in image.split("/")[-1]

            if pull_policy == "Never":
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: imagePullPolicy 'Never' - Container will never pull security updates"
                )
            elif pull_policy == "IfNotPresent" and has_mutable_tag and not has_digest:
                findings["LOW"].append(
                    f"ℹ️  {container_id}: imagePullPolicy 'IfNotPresent' on mutable tag - May run stale image"
                )

            # --- RESOURCE LIMITS CHECKS ---

            resources = container.get("resources", {})
            limits = resources.get("limits", {})
            requests = resources.get("requests", {})

            if not limits:
                findings["MEDIUM"].append(
                    f"⚠️  {container_id}: No resource LIMITS set - Can consume unlimited CPU/memory (DoS risk)"
                )
            else:
                if "memory" not in limits:
                    findings["MEDIUM"].append(
                        f"⚠️  {container_id}: No memory limit - Can consume all available memory"
                    )
                if "cpu" not in limits:
                    findings["LOW"].append(
                        f"ℹ️  {container_id}: No CPU limit - Can consume all available CPU"
                    )

            if not requests:
                findings["LOW"].append(
                    f"ℹ️  {container_id}: No resource REQUESTS set - Scheduler cannot make optimal placement decisions"
                )

            # --- LIVENESS/READINESS PROBES ---

            if not container.get("livenessProbe"):
                findings["LOW"].append(
                    f"ℹ️  {container_id}: No liveness probe - Kubernetes cannot detect and restart unhealthy containers"
                )

            if not container.get("readinessProbe"):
                findings["LOW"].append(
                    f"ℹ️  {container_id}: No readiness probe - May receive traffic before ready"
                )

            # --- ENVIRONMENT VARIABLE SECRETS ---

            env_vars = container.get("env", [])
            for env in env_vars:
                env_name = env.get("name", "")
                if env.get("value"):  # Direct value, not from secret/configmap
                    if any(keyword in env_name.lower() for keyword in ["password", "secret", "token", "key", "api"]):
                        findings["HIGH"].append(
                            f"⚠️  {container_id}: Potentially sensitive env var '{env_name}' set as plain value - Use secrets instead"
                        )

                # Check for secrets mounted as env vars (less secure than volume mounts)
                if env.get("valueFrom", {}).get("secretKeyRef"):
                    findings["MEDIUM"].append(
                        f"⚠️  {container_id}: Secret '{env.get('valueFrom', {}).get('secretKeyRef', {}).get('name')}' mounted as env var - Volume mounts are more secure"
                    )

        # --- VOLUME MOUNT CHECKS ---

        volumes = spec.get("volumes", [])
        for volume in volumes:
            vol_name = volume.get("name", "unknown")

            # Check for hostPath mounts
            host_path = volume.get("hostPath", {})
            if host_path:
                path = host_path.get("path", "")
                severity = "CRITICAL"

                # Check if it's a sensitive path
                for sensitive_path in SENSITIVE_HOST_PATHS:
                    if path.startswith(sensitive_path) or path == sensitive_path:
                        findings[severity].append(
                            f"🚨 {pod_id}: Mounts SENSITIVE host path '{path}' - Can access/modify critical host files"
                        )
                        break
                else:
                    findings["HIGH"].append(
                        f"⚠️  {pod_id}: Mounts host path '{path}' - Breaks container isolation"
                    )

            # Check for emptyDir with memory medium
            empty_dir = volume.get("emptyDir", {})
            if empty_dir and empty_dir.get("medium") == "Memory":
                if not empty_dir.get("sizeLimit"):
                    findings["MEDIUM"].append(
                        f"⚠️  {pod_id}: EmptyDir volume '{vol_name}' uses memory without size limit - Can consume all node memory"
                    )

        # --- SERVICE ACCOUNT CHECKS ---

        service_account = spec.get("serviceAccountName") or spec.get("serviceAccount")
        if not service_account or service_account == "default":
            findings["MEDIUM"].append(
                f"⚠️  {pod_id}: Using 'default' service account - Consider dedicated service account with minimal RBAC"
            )

        # Check if service account token is auto-mounted
        automount_sa_token = spec.get("automountServiceAccountToken")
        if automount_sa_token is None or automount_sa_token is True:
            findings["LOW"].append(
                f"ℹ️  {pod_id}: Service account token auto-mounted - Disable if pod doesn't need K8s API access"
            )

        # --- APPARMOR/SELINUX/SECCOMP CHECKS ---

        annotations = meta.get("annotations", {})

        # Check for AppArmor profile
        has_apparmor = any("apparmor" in k.lower() for k in annotations.keys())
        if not has_apparmor:
            findings["LOW"].append(
                f"ℹ️  {pod_id}: No AppArmor profile specified - Consider adding for additional security"
            )

        # Check for SELinux context
        selinux_options = pod_security_context.get("seLinuxOptions")
        if not selinux_options:
            findings["INFO"].append(
                f"ℹ️  {pod_id}: No SELinux context specified"
            )

        # Check for seccomp profile
        seccomp_profile = pod_security_context.get("seccompProfile") or \
                          annotations.get("seccomp.security.alpha.kubernetes.io/pod")
        if not seccomp_profile:
            findings["LOW"].append(
                f"ℹ️  {pod_id}: No seccomp profile specified - Consider using 'RuntimeDefault' or custom profile"
            )

    # Generate summary
    total_findings = sum(len(f) for f in findings.values())

    if total_findings == 0:
        return f"✅ Pod Security Scan Complete: {scanned_pods} pods scanned, no issues found.", {}, None

    summary = "--- OFFLINE POD SECURITY SCAN ---\n"
    summary += f"Scanned {scanned_pods} of {total_pods} pods. Found {total_findings} potential security issues:\n\n"

    # Add findings by severity
    for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if findings[severity]:
            summary += f"\n### {severity} ({len(findings[severity])} issues)\n"

            # Control truncation based on full_output flag
            if full_output:
                # Show all findings
                for finding in findings[severity]:
                    summary += f"{finding}\n"
            else:
                # Limit to first 20 per severity to avoid overwhelming output
                for finding in findings[severity][:20]:
                    summary += f"{finding}\n"
                if len(findings[severity]) > 20:
                    summary += f"... and {len(findings[severity]) - 20} more {severity} findings\n"
                    summary += f"(Use --full-output to see all findings)\n"

    summary += "\n--- CHECKS PERFORMED ---\n"
    summary += "✓ Privileged containers and host namespace access\n"
    summary += "✓ Running as root (UID 0) and privilege escalation\n"
    summary += "✓ Linux capabilities (dangerous capabilities added)\n"
    summary += "✓ Read-only root filesystem enforcement\n"
    summary += "✓ Image security (latest tags, digest pinning, registry trust)\n"
    summary += "✓ Resource limits and requests (CPU/memory)\n"
    summary += "✓ Liveness and readiness probes\n"
    summary += "✓ Secrets in environment variables\n"
    summary += "✓ HostPath mounts and sensitive path access\n"
    summary += "✓ Service account configuration and token mounting\n"
    summary += "✓ AppArmor, SELinux, and seccomp profiles\n"
    summary += "\n(Note: This offline scan checks pod configurations. Runtime behavior analysis requires additional tools.)\n"

    return summary, findings, None


