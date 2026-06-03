"""Cluster client wrapper for oc/kubectl subprocess calls.

All scanner modules should use these functions instead of calling
subprocess.check_output directly. This centralizes error handling,
simplifies mocking in tests (one patch point), and enables future
features like caching, dry-run mode, and audit logging.
"""

import json
import subprocess

from mango.constants import OC

_kubeconfig = None


def set_kubeconfig(path):
    """Set the kubeconfig file path for all subsequent commands."""
    global _kubeconfig
    _kubeconfig = path


def get_kubeconfig():
    """Return the current kubeconfig path, or None for default."""
    return _kubeconfig


def _kubeconfig_args():
    """Return ['--kubeconfig', path] if set, else []."""
    if _kubeconfig:
        return ["--kubeconfig", _kubeconfig]
    return []


def run(cmd_args, timeout=30, stderr=subprocess.PIPE):
    """Run an oc/kubectl command and return raw output bytes.

    Raises subprocess.CalledProcessError on non-zero exit.
    """
    cmd = [OC] + _kubeconfig_args() + list(cmd_args)
    return subprocess.check_output(cmd, stderr=stderr, timeout=timeout)


def get_json(resource, namespace=None, all_namespaces=False, extra_args=None):
    """Fetch a resource list as JSON and return parsed items list.

    Returns empty list on error (permission denied, resource not found, etc.).
    """
    cmd = ["get", resource, "-o", "json"]
    if all_namespaces:
        cmd.append("-A")
    elif namespace:
        cmd.extend(["-n", namespace])
    if extra_args:
        cmd.extend(extra_args)
    try:
        output = run(cmd)
        if not output or not output.strip():
            return []
        return json.loads(output).get("items", [])
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
        return []


def get_single_json(resource, name, namespace=None):
    """Fetch a single named resource as JSON dict.

    Returns empty dict on error.
    """
    cmd = ["get", resource, name, "-o", "json"]
    if namespace:
        cmd.extend(["-n", namespace])
    try:
        output = run(cmd)
        return json.loads(output)
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
        return {}


def get_text(cmd_args, timeout=30):
    """Run a command and return decoded text output.

    Returns empty string on error.
    """
    try:
        output = run(cmd_args, timeout=timeout, stderr=subprocess.DEVNULL)
        return output.decode("utf-8", errors="ignore").strip()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return ""


def get_logs(pod_name, namespace, tail=50, timeout=30):
    """Fetch pod logs. Returns decoded log text or empty string on error."""
    try:
        cmd = [OC] + _kubeconfig_args() + ["logs", pod_name, "-n", namespace, "--all-containers=true", f"--tail={tail}"]
        output = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=timeout)
        return output.decode("utf-8", errors="ignore")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return ""


def auth_can_i(verb, resource, sa_namespace=None, sa_name=None, target_namespace=None, timeout=10):
    """Test if a service account can perform an action. Returns True/False."""
    try:
        cmd = ["auth", "can-i", verb, resource]
        if sa_namespace and sa_name:
            cmd.append(f"--as=system:serviceaccount:{sa_namespace}:{sa_name}")
        if target_namespace:
            cmd.extend(["-n", target_namespace])
        output = run(cmd, timeout=timeout)
        return "yes" in output.decode().lower()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return False


def exec_in_pod(pod_name, namespace, command, timeout=10):
    """Execute a command in a pod and return (exit_code, stdout)."""
    try:
        cmd = [OC] + _kubeconfig_args() + ["exec", "-n", namespace, pod_name, "--"] + command
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=timeout)
        return 0, output.decode("utf-8", errors="ignore").strip()
    except subprocess.CalledProcessError as e:
        return e.returncode, e.output.decode("utf-8", errors="ignore").strip() if e.output else ""
    except subprocess.TimeoutExpired:
        return -1, "timeout"
    except OSError as e:
        return -1, str(e)


def run_pod(name, namespace, image, overrides_json, timeout=30):
    """Deploy an ephemeral pod via oc run. Returns True on success."""
    try:
        cmd = [OC] + _kubeconfig_args() + ["run", name, f"--image={image}", "--restart=Never", "-n", namespace, f"--overrides={overrides_json}"]
        subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=timeout)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return False


def wait_for_pod(name, namespace, condition="Ready", timeout=60):
    """Wait for a pod condition. Returns True on success."""
    try:
        cmd = [OC] + _kubeconfig_args() + ["wait", f"--for=condition={condition}", f"pod/{name}", "-n", namespace, f"--timeout={timeout}s"]
        subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=timeout + 5)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return False


def apply_json(resource_dict, namespace=None):
    """Apply a resource from a dict (via oc apply -f -). Returns True on success."""
    try:
        cmd = [OC] + _kubeconfig_args() + ["apply", "-f", "-"]
        if namespace:
            cmd.extend(["-n", namespace])
        input_data = json.dumps(resource_dict).encode()
        subprocess.check_output(cmd, input=input_data, stderr=subprocess.PIPE, timeout=30)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return False


def delete_resource(resource_type, name, namespace=None, grace_period=5):
    """Delete a named resource. Returns True on success."""
    try:
        cmd = [OC] + _kubeconfig_args() + ["delete", resource_type, name, f"--grace-period={grace_period}"]
        if namespace:
            cmd.extend(["-n", namespace])
        subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=15)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return False


def delete_pod(name, namespace, grace_period=5):
    """Delete a pod. Returns True on success."""
    try:
        cmd = [OC] + _kubeconfig_args() + ["delete", "pod", name, "-n", namespace, f"--grace-period={grace_period}"]
        subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=15)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return False


def get_cluster_context():
    """Return a dict identifying the current cluster: context name, server URL, user.

    Returns empty strings for fields that can't be determined.
    """
    context = get_text(["config", "current-context"], timeout=5)
    server = get_text(["whoami", "--show-server"], timeout=5) if OC == "oc" else ""
    if not server:
        server = get_text(["config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"], timeout=5)
    user = get_text(["whoami"], timeout=5) if OC == "oc" else ""
    return {"context": context, "server": server, "user": user}
