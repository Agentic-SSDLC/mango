"""Cluster client wrapper for oc/kubectl subprocess calls."""

import json
import subprocess
from kubectl_recon.constants import OC


def run(cmd_args, timeout=30):
    """Run an oc/kubectl command and return raw output bytes."""
    cmd = [OC] + list(cmd_args)
    return subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=timeout)


def get_json(resource, namespace=None, all_namespaces=False, extra_args=None):
    """Fetch a resource as JSON and return parsed items list."""
    cmd = ["get", resource, "-o", "json"]
    if all_namespaces:
        cmd.append("-A")
    elif namespace:
        cmd.extend(["-n", namespace])
    if extra_args:
        cmd.extend(extra_args)
    output = run(cmd)
    return json.loads(output).get("items", [])


def get_single_json(resource, name, namespace=None):
    """Fetch a single named resource as JSON."""
    cmd = ["get", resource, name, "-o", "json"]
    if namespace:
        cmd.extend(["-n", namespace])
    output = run(cmd)
    return json.loads(output)


def auth_can_i(verb, resource, sa_namespace, sa_name, timeout=10):
    """Test if a service account can perform an action. Returns True/False."""
    try:
        cmd = [OC, "auth", "can-i", verb, resource,
               f"--as=system:serviceaccount:{sa_namespace}:{sa_name}"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=timeout)
        return "yes" in output.decode().lower()
    except subprocess.CalledProcessError:
        return False
    except Exception:
        return False


def exec_in_pod(pod_name, namespace, command, timeout=10):
    """Execute a command in a pod and return (exit_code, stdout)."""
    try:
        cmd = [OC, "exec", "-n", namespace, pod_name, "--"] + command
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE, timeout=timeout)
        return 0, output.decode("utf-8", errors="ignore").strip()
    except subprocess.CalledProcessError as e:
        return e.returncode, e.output.decode("utf-8", errors="ignore").strip() if e.output else ""
    except subprocess.TimeoutExpired:
        return -1, "timeout"
    except Exception as e:
        return -1, str(e)
