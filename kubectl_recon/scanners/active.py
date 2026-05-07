"""In-cluster active reconnaissance via ephemeral pod."""

import json
import random
import subprocess
import sys

from kubectl_recon.constants import OC

DEFAULT_RECON_IMAGE = "alpine/curl:latest"


def _exec_in_pod(pod_name, namespace, command, timeout=10):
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


def _get_services_for_recon(namespace):
    """Get services and their ClusterIPs/ports for targeted probing."""
    services = []
    try:
        cmd = [OC, "get", "services", "-n", namespace, "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        for svc in json.loads(output).get("items", []):
            name = svc.get("metadata", {}).get("name", "")
            ns = svc.get("metadata", {}).get("namespace", namespace)
            cluster_ip = svc.get("spec", {}).get("clusterIP", "")
            if cluster_ip and cluster_ip != "None":
                for port in svc.get("spec", {}).get("ports", []):
                    services.append(
                        {
                            "name": name,
                            "namespace": ns,
                            "ip": cluster_ip,
                            "port": port.get("port"),
                            "protocol": port.get("protocol", "TCP"),
                        }
                    )
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
        pass
    return services


def _get_node_ips():
    """Get node internal IPs for kubelet probing."""
    ips = []
    try:
        cmd = [OC, "get", "nodes", "-o", "json"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        for node in json.loads(output).get("items", []):
            for addr in node.get("status", {}).get("addresses", []):
                if addr.get("type") == "InternalIP":
                    ips.append(addr["address"])
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
        pass
    return ips


def _get_pods_for_port_scan(namespace):
    """Get running pods with their IPs and declared container ports."""
    pods = []
    try:
        cmd = [OC, "get", "pods", "-n", namespace, "-o", "json", "--field-selector=status.phase=Running"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        for pod in json.loads(output).get("items", []):
            name = pod.get("metadata", {}).get("name", "")
            pod_ip = pod.get("status", {}).get("podIP", "")
            if not pod_ip:
                continue
            declared_ports = set()
            for container in pod.get("spec", {}).get("containers", []):
                for port in container.get("ports", []):
                    declared_ports.add(port.get("containerPort"))
            pods.append({"name": name, "ip": pod_ip, "declared_ports": declared_ports})
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
        pass
    return pods


def run_active_recon(namespace, image=None, timeout=120, dry_run=False, cross_ns_targets=None):
    """Deploy an ephemeral recon pod and run active checks from inside the cluster."""
    findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
    image = image or DEFAULT_RECON_IMAGE
    ns = namespace or "default"
    pod_name = f"recon-{random.randint(10000, 99999)}"

    pod_overrides = json.dumps(
        {
            "apiVersion": "v1",
            "spec": {
                "containers": [
                    {
                        "name": "recon",
                        "image": image,
                        "command": ["sleep", str(timeout)],
                        "resources": {
                            "limits": {"cpu": "100m", "memory": "128Mi"},
                            "requests": {"cpu": "50m", "memory": "64Mi"},
                        },
                        "securityContext": {"allowPrivilegeEscalation": False},
                    }
                ],
                "restartPolicy": "Never",
                "activeDeadlineSeconds": timeout,
            },
        }
    )

    if dry_run:
        print(f"\n{'=' * 70}")
        print("ACTIVE RECON — DRY RUN (no pod will be deployed)")
        print(f"{'=' * 70}\n")
        print(f"Pod name:  {pod_name}")
        print(f"Namespace: {ns}")
        print(f"Image:     {image}")
        print(f"Timeout:   {timeout}s")
        print(f"\nPod spec:\n{json.dumps(json.loads(pod_overrides), indent=2)}")
        print("\nChecks that would run:")
        print("  1. Cloud metadata service probe (169.254.169.254)")
        print("  2. SA token permission test (Kubernetes API)")
        print("  3. Egress test (outbound internet)")
        print("  4. Kubelet API probe (node IPs port 10250)")
        print("  5. Cross-namespace service access")
        print("  6. Internal service TLS validation")
        print("  7. Plaintext service detection")
        print("  8. Undeclared open port scan (pod IPs vs declared containerPorts)")
        print(f"{'=' * 70}")
        return "", findings, None

    services = _get_services_for_recon(ns)
    node_ips = _get_node_ips()
    target_pods = _get_pods_for_port_scan(ns)

    cross_ns_services = []
    if cross_ns_targets:
        for target_ns in cross_ns_targets:
            if target_ns != ns:
                cross_ns_services.extend(_get_services_for_recon(target_ns))
    else:
        for probe_ns in ["default", "kube-system"]:
            if probe_ns != ns:
                cross_ns_services.extend(_get_services_for_recon(probe_ns))

    print(f"\n🎯 Deploying active recon pod '{pod_name}' in namespace '{ns}'...", file=sys.stderr)
    print(f"   Image: {image}", file=sys.stderr)
    print(f"   Timeout: {timeout}s", file=sys.stderr)

    try:
        deploy_cmd = [
            OC,
            "run",
            pod_name,
            f"--image={image}",
            "--restart=Never",
            "-n",
            ns,
            f"--overrides={pod_overrides}",
        ]
        subprocess.check_output(deploy_cmd, stderr=subprocess.PIPE, timeout=30)

        print("   Waiting for pod to be ready...", file=sys.stderr)
        wait_cmd = [OC, "wait", "--for=condition=Ready", f"pod/{pod_name}", "-n", ns, "--timeout=60s"]
        subprocess.check_output(wait_cmd, stderr=subprocess.PIPE, timeout=65)
        print("   Pod is running. Executing checks...\n", file=sys.stderr)

        # Check 1: Cloud metadata service
        print("   [1/8] Probing cloud metadata service...", file=sys.stderr)
        rc, out = _exec_in_pod(pod_name, ns, ["curl", "-s", "-m", "3", "http://169.254.169.254/latest/meta-data/"])
        if rc == 0 and out and "404" not in out:
            findings["CRITICAL"].append(
                f"🚨 {ns}/{pod_name}: Metadata service accessible at 169.254.169.254 - Cloud credentials may be exposed"
            )
        else:
            # Try Azure
            rc2, out2 = _exec_in_pod(
                pod_name,
                ns,
                [
                    "curl",
                    "-s",
                    "-m",
                    "3",
                    "-H",
                    "Metadata:true",
                    "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
                ],
            )
            if rc2 == 0 and out2 and "error" not in out2.lower():
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{pod_name}: Azure metadata service accessible - Instance metadata exposed"
                )

        # Check 2: SA token permissions
        print("   [2/8] Testing service account token permissions...", file=sys.stderr)
        rc, out = _exec_in_pod(pod_name, ns, ["curl", "-sk", "https://kubernetes.default.svc/api/v1/namespaces"])
        if rc == 0 and "items" in out:
            ns_count = out.count('"name"')
            findings["HIGH"].append(
                f"⚠️  {ns}/{pod_name}: SA token can list namespaces ({ns_count} visible) - Excessive SA token permissions"
            )
        rc, out = _exec_in_pod(pod_name, ns, ["curl", "-sk", "https://kubernetes.default.svc/api/v1/secrets"])
        if rc == 0 and "items" in out:
            findings["CRITICAL"].append(
                f"🚨 {ns}/{pod_name}: SA token can list cluster secrets - Excessive SA token permissions"
            )

        # Check 3: Egress (internet access)
        print("   [3/8] Testing egress (internet access)...", file=sys.stderr)
        rc, out = _exec_in_pod(pod_name, ns, ["curl", "-s", "-m", "5", "https://ifconfig.me"])
        if rc == 0 and out and len(out) < 50:
            findings["MEDIUM"].append(
                f"⚠️  {ns}/{pod_name}: Unrestricted egress - Pod can reach internet (IP: {out.strip()[:20]})"
            )

        # Check 4: Kubelet API
        print("   [4/8] Probing kubelet API on nodes...", file=sys.stderr)
        for node_ip in node_ips[:3]:
            rc, out = _exec_in_pod(pod_name, ns, ["curl", "-sk", "-m", "3", f"https://{node_ip}:10250/pods"])
            if rc == 0 and "items" in out:
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{pod_name}: Kubelet API accessible at {node_ip}:10250 - Can list/exec into pods on node"
                )
                break
            rc, out = _exec_in_pod(pod_name, ns, ["curl", "-s", "-m", "3", f"http://{node_ip}:10255/pods"])
            if rc == 0 and "items" in out:
                findings["HIGH"].append(f"⚠️  {ns}/{pod_name}: Kubelet read-only API accessible at {node_ip}:10255")
                break

        # Check 5: Cross-namespace service access
        print(f"   [5/8] Testing cross-namespace access ({len(cross_ns_services)} services)...", file=sys.stderr)
        for svc in cross_ns_services[:10]:
            fqdn = f"{svc['name']}.{svc['namespace']}.svc.cluster.local"
            rc, out = _exec_in_pod(
                pod_name,
                ns,
                ["curl", "-s", "-m", "2", "-o", "/dev/null", "-w", "%{http_code}", f"http://{fqdn}:{svc['port']}"],
            )
            if rc == 0 and out and out != "000":
                findings["MEDIUM"].append(
                    f"⚠️  {ns}/{pod_name}: Cross-namespace access to {svc['namespace']}/{svc['name']}:{svc['port']} reachable (HTTP {out})"
                )

        # Check 6: TLS validation on local services
        print(f"   [6/8] Checking TLS on local services ({len(services)} services)...", file=sys.stderr)
        for svc in services[:10]:
            if svc["port"] in (443, 8443, 6443, 9443):
                rc, out = _exec_in_pod(
                    pod_name,
                    ns,
                    ["sh", "-c", f"echo | openssl s_client -connect {svc['ip']}:{svc['port']} 2>&1 | head -20"],
                    timeout=8,
                )
                if "verify error" in out.lower() or "certificate has expired" in out.lower():
                    findings["HIGH"].append(
                        f"⚠️  {ns}/{svc['name']}: Weak TLS - certificate issue on {svc['name']}:{svc['port']}"
                    )
                elif "CONNECTED" not in out and rc != 0:
                    pass

        # Check 7: Plaintext service detection
        print("   [7/8] Checking for plaintext services...", file=sys.stderr)
        for svc in services[:10]:
            if svc["port"] in (80, 8080, 8000, 3000, 5000):
                rc, out = _exec_in_pod(
                    pod_name,
                    ns,
                    [
                        "curl",
                        "-s",
                        "-m",
                        "2",
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        f"http://{svc['ip']}:{svc['port']}",
                    ],
                )
                if rc == 0 and out and out != "000":
                    findings["MEDIUM"].append(
                        f"⚠️  {ns}/{svc['name']}: Plaintext HTTP service on port {svc['port']} - No TLS"
                    )

        # Check 8: Undeclared open port scan
        scan_pods = [p for p in target_pods if p["name"] != pod_name]
        print(f"   [8/8] Scanning for undeclared open ports ({len(scan_pods)} pods)...", file=sys.stderr)
        common_ports = "22,80,443,2379,2380,3000,3306,4443,5000,5432,5672,6379,6443,8080,8443,8888,9090,9200,9443,10250,10255,15000,15020,27017"
        for pod_info in scan_pods[:10]:
            rc, out = _exec_in_pod(
                pod_name,
                ns,
                ["nmap", "-sT", "-p", common_ports, "--open", "-T4", "--max-retries", "1", pod_info["ip"], "-oG", "-"],
                timeout=15,
            )
            if rc == 0 and "Ports:" in out:
                for line in out.splitlines():
                    if "Ports: " not in line:
                        continue
                    port_section = line.split("Ports: ")[1]
                    for entry in port_section.split(","):
                        entry = entry.strip()
                        if "/open/" in entry:
                            try:
                                port_num = int(entry.split("/")[0])
                                if port_num not in pod_info["declared_ports"]:
                                    findings["HIGH"].append(
                                        f"⚠️  {ns}/{pod_info['name']}: Undeclared open port {port_num} on pod IP {pod_info['ip']} - Not in container spec"
                                    )
                            except (ValueError, IndexError):
                                pass

    except subprocess.TimeoutExpired:
        print("   ❌ Pod deployment timed out", file=sys.stderr)
        return "", findings, "Recon pod deployment timed out"
    except subprocess.CalledProcessError as e:
        err_msg = e.stderr.decode("utf-8", errors="ignore") if e.stderr else str(e)
        print(f"   ❌ Pod deployment failed: {err_msg[:200]}", file=sys.stderr)
        return "", findings, f"Recon pod deployment failed: {err_msg[:100]}"
    finally:
        print(f"\n   🧹 Cleaning up recon pod '{pod_name}'...", file=sys.stderr)
        try:
            subprocess.check_output(
                [OC, "delete", "pod", pod_name, "-n", ns, "--grace-period=5"], stderr=subprocess.PIPE, timeout=15
            )
            print("   ✅ Recon pod deleted", file=sys.stderr)
        except (subprocess.CalledProcessError, json.JSONDecodeError, OSError):
            print(f"   ⚠️  Could not delete pod '{pod_name}' in '{ns}' — clean up manually", file=sys.stderr)

    total = sum(len(v) for v in findings.values())
    summary = "--- ACTIVE RECON RESULTS ---\n"
    summary += f"Pod: {pod_name} in {ns} (image: {image})\n"
    summary += "Checks: 8 executed\n"
    if total:
        summary += f"Found {total} active recon finding(s)\n"
    else:
        summary += "No active recon issues found\n"

    return summary, findings, None
