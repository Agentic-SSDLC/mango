"""In-cluster active reconnaissance via ephemeral pod."""

import json
import random
import sys

from kubectl_recon.client import delete_pod as _client_delete_pod
from kubectl_recon.client import exec_in_pod as _exec_in_pod
from kubectl_recon.client import get_json, run_pod, wait_for_pod

DEFAULT_RECON_IMAGE = "alpine/curl:latest"


def _get_services_for_recon(namespace):
    """Get services and their ClusterIPs/ports for targeted probing."""
    services = []
    for svc in get_json("services", namespace=namespace):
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
    return services


def _get_node_ips():
    """Get node internal IPs for kubelet probing."""
    ips = []
    for node in get_json("nodes"):
        for addr in node.get("status", {}).get("addresses", []):
            if addr.get("type") == "InternalIP":
                ips.append(addr["address"])
    return ips


def _get_pods_for_port_scan(namespace):
    """Get running pods with their IPs and declared container ports."""
    pods = []
    for pod in get_json("pods", namespace=namespace, extra_args=["--field-selector=status.phase=Running"]):
        name = pod.get("metadata", {}).get("name", "")
        pod_ip = pod.get("status", {}).get("podIP", "")
        if not pod_ip:
            continue
        declared_ports = set()
        for container in pod.get("spec", {}).get("containers", []):
            for port in container.get("ports", []):
                declared_ports.add(port.get("containerPort"))
        pods.append({"name": name, "ip": pod_ip, "declared_ports": declared_ports})
    return pods


def run_active_recon(
    namespace,
    image=None,
    timeout=120,
    dry_run=False,
    cross_ns_targets=None,
    operator_info=None,
    port_scan_scope="top1000",
):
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
        if not run_pod(pod_name, ns, image, pod_overrides):
            return "", findings, "Recon pod deployment failed"

        print("   Waiting for pod to be ready...", file=sys.stderr)
        if not wait_for_pod(pod_name, ns, timeout=60):
            return "", findings, "Recon pod did not become ready"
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

        if port_scan_scope == "full":
            nmap_port_args = ["-p-"]
            scan_timeout = 120
            scope_label = "all 65535 ports"
        elif port_scan_scope == "none":
            scan_pods = []
            nmap_port_args = []
            scan_timeout = 0
            scope_label = "skipped"
        else:
            nmap_port_args = ["--top-ports", "1000"]
            scan_timeout = 30
            scope_label = "top 1000 ports"

        if scan_pods:
            print(
                f"   [8/8] Scanning for undeclared open ports ({len(scan_pods)} pods, {scope_label})...",
                file=sys.stderr,
            )

        # Collect all known ports from services so we can compare against pod scans
        known_svc_ports = {svc["port"] for svc in services if svc.get("port")}

        for pod_info in scan_pods[:10]:
            all_known = pod_info["declared_ports"] | known_svc_ports
            rc, out = _exec_in_pod(
                pod_name,
                ns,
                ["nmap", "-sT", *nmap_port_args, "--open", "-T4", "--max-retries", "1", pod_info["ip"], "-oG", "-"],
                timeout=scan_timeout,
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
                                if port_num not in all_known:
                                    findings["HIGH"].append(
                                        f"⚠️  {ns}/{pod_info['name']}: Undeclared open port {port_num} on pod IP {pod_info['ip']} - Not in container spec or services"
                                    )
                            except (ValueError, IndexError):
                                pass

        # Check 9 (baseline): DNS service discovery
        print("   [9/11] Discovering services via DNS enumeration...", file=sys.stderr)
        common_services = ["kubernetes", "redis", "postgres", "mysql", "mongodb", "elasticsearch", "rabbitmq", "kafka"]
        probe_namespaces = ["default", "kube-system"]
        if cross_ns_targets:
            probe_namespaces.extend(cross_ns_targets)
        for probe_ns in set(probe_namespaces):
            if probe_ns == ns:
                continue
            for svc_name in common_services:
                fqdn = f"{svc_name}.{probe_ns}.svc.cluster.local"
                rc, out = _exec_in_pod(
                    pod_name, ns, ["sh", "-c", f"nslookup {fqdn} 2>/dev/null | grep -c Address"], timeout=3
                )
                if rc == 0 and out.strip() not in ("0", "1", ""):
                    findings["INFO"].append(
                        f"ℹ️  DNS discovery: Service '{svc_name}' exists in namespace '{probe_ns}' (resolved via {fqdn})"
                    )

        # Operator-specific checks (10-12) -- only when operator_info is provided
        num_checks = 9
        if operator_info:
            operator_ns = operator_info.get("namespace", "")
            crds = operator_info.get("crds_owned", [])

            # Check 9: CR creation permissions
            if crds:
                num_checks += 1
                print(f"   [9/{num_checks + 2}] Testing CR creation permissions for operator CRDs...", file=sys.stderr)
                for crd in crds:
                    crd_name = crd.get("name", "")
                    plural = crd_name.split(".")[0] if "." in crd_name else crd_name
                    group = ".".join(crd_name.split(".")[1:]) if "." in crd_name else ""
                    resource = f"{plural}.{group}" if group else plural

                    rc, out = _exec_in_pod(
                        pod_name,
                        ns,
                        [
                            "sh",
                            "-c",
                            f"curl -sk https://kubernetes.default.svc/apis/{group}/v1alpha1/namespaces/{ns}/{plural} -o /dev/null -w '%{{http_code}}'",
                        ],
                        timeout=5,
                    )
                    from kubectl_recon.client import auth_can_i as _auth_can_i

                    can_create = _auth_can_i("create", resource)
                    if can_create:
                        findings["CRITICAL"].append(
                            f"🚨 {ns}/{pod_name}: Recon pod SA can CREATE {crd.get('kind', crd_name)} CRs "
                            f"-- Direct escalation to operator SA ({operator_info.get('service_accounts', ['?'])[0]})"
                        )

            # Check 10: Operator config writability
            num_checks += 1
            print(f"   [10/{num_checks + 1}] Testing operator config writability...", file=sys.stderr)
            from kubectl_recon.client import auth_can_i as _auth_can_i

            if _auth_can_i("update", "configmaps", sa_namespace=ns):
                findings["HIGH"].append(
                    f"⚠️  {ns}/{pod_name}: Recon pod SA can modify ConfigMaps in operator namespace -- Config injection risk"
                )
            if _auth_can_i("update", "secrets", sa_namespace=ns):
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{pod_name}: Recon pod SA can modify Secrets in operator namespace -- Credential injection risk"
                )

            # Check 11: Operator pod exec access
            num_checks += 1
            print(f"   [11/{num_checks}] Testing operator pod exec access...", file=sys.stderr)
            if _auth_can_i("create", "pods/exec", sa_namespace=operator_ns):
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{pod_name}: Recon pod SA can exec into pods in operator namespace '{operator_ns}' "
                    f"-- Direct path to operator SA token theft"
                )

        # --- Container Privilege Escalation Checks ---
        print("\n   [12/23] Scanning for SUID/SGID binaries...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name, ns, ["sh", "-c", "find / -perm -4000 -type f 2>/dev/null | head -20"], timeout=15
        )
        if rc == 0 and out and out.strip():
            suid_bins = [b.strip() for b in out.strip().splitlines() if b.strip()]
            gtfobins = {
                "find",
                "vim",
                "python",
                "python3",
                "perl",
                "nmap",
                "bash",
                "sh",
                "env",
                "awk",
                "cp",
                "mv",
                "less",
                "more",
                "nano",
                "tar",
                "zip",
            }
            dangerous = [b for b in suid_bins if any(g in b.split("/")[-1] for g in gtfobins)]
            if dangerous:
                findings["HIGH"].append(
                    f"⚠️  {ns}/{pod_name}: SUID binaries enabling privesc: {', '.join(dangerous[:5])} [K8S-SEC-060]"
                )
            else:
                findings["INFO"].append(
                    f"ℹ️  {ns}/{pod_name}: {len(suid_bins)} SUID binary(ies) found (none known-exploitable)"
                )

        print("   [13/23] Checking effective capabilities...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name, ns, ["sh", "-c", "grep CapEff /proc/self/status | awk '{print $NF}'"], timeout=5
        )
        if rc == 0 and out and out.strip():
            try:
                cap_hex = int(out.strip(), 16)
                cap_map = {
                    0: "CAP_CHOWN",
                    1: "CAP_DAC_OVERRIDE",
                    2: "CAP_DAC_READ_SEARCH",
                    3: "CAP_FOWNER",
                    5: "CAP_KILL",
                    6: "CAP_SETGID",
                    7: "CAP_SETUID",
                    10: "CAP_NET_BIND_SERVICE",
                    12: "CAP_NET_ADMIN",
                    13: "CAP_NET_RAW",
                    21: "CAP_SYS_ADMIN",
                    16: "CAP_SYS_MODULE",
                    17: "CAP_SYS_RAWIO",
                    19: "CAP_SYS_PTRACE",
                    22: "CAP_SYS_BOOT",
                    18: "CAP_SYS_CHROOT",
                    27: "CAP_MKNOD",
                    29: "CAP_AUDIT_WRITE",
                    24: "CAP_SYS_RESOURCE",
                }
                dangerous_caps = [name for bit, name in cap_map.items() if cap_hex & (1 << bit)]
                escape_caps = [
                    c
                    for c in dangerous_caps
                    if c in ("CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_SYS_RAWIO")
                ]
                if escape_caps:
                    findings["CRITICAL"].append(
                        f"🚨 {ns}/{pod_name}: Container escape capabilities: {', '.join(escape_caps)} [K8S-SEC-061]"
                    )
                elif dangerous_caps:
                    findings["HIGH"].append(
                        f"⚠️  {ns}/{pod_name}: Dangerous effective capabilities: {', '.join(dangerous_caps[:8])} [K8S-SEC-061]"
                    )
            except ValueError:
                pass

        print("   [14/23] Checking writable sensitive paths...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name,
            ns,
            [
                "sh",
                "-c",
                'for f in /etc/passwd /etc/shadow /etc/group /etc/sudoers; do test -w "$f" 2>/dev/null && echo "WRITABLE:$f"; done; for d in /etc/cron.d /etc/cron.daily /etc/sudoers.d /root/.ssh /var/spool/cron /etc/systemd/system; do test -w "$d" 2>/dev/null && echo "WRITABLE:$d"; done',
            ],
            timeout=5,
        )
        if rc == 0 and out and "WRITABLE:" in out:
            writable = [line.split("WRITABLE:")[1] for line in out.strip().splitlines() if "WRITABLE:" in line]
            privesc_files = [w for w in writable if w in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers")]
            persist_dirs = [w for w in writable if w not in privesc_files]
            if privesc_files:
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{pod_name}: Writable auth files: {', '.join(privesc_files)} "
                    f"-- add root user without password [K8S-SEC-062]"
                )
            if persist_dirs:
                findings["HIGH"].append(
                    f"⚠️  {ns}/{pod_name}: Writable sensitive paths: {', '.join(persist_dirs)} "
                    f"-- persistence possible [K8S-SEC-062]"
                )

        print("   [15/23] Checking container escape vectors...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name,
            ns,
            [
                "sh",
                "-c",
                "for f in /proc/sysrq-trigger /proc/sys/kernel/core_pattern /etc/ld.so.preload /etc/ld.so.conf; "
                'do test -w "$f" 2>/dev/null && echo "ESCAPE:$f"; done',
            ],
            timeout=5,
        )
        if rc == 0 and out and "ESCAPE:" in out:
            escape_paths = [line.split("ESCAPE:")[1] for line in out.strip().splitlines() if "ESCAPE:" in line]
            for ep in escape_paths:
                if "core_pattern" in ep:
                    findings["CRITICAL"].append(
                        f"🚨 {ns}/{pod_name}: Writable /proc/sys/kernel/core_pattern "
                        f"-- execute arbitrary commands as root on segfault [K8S-SEC-062]"
                    )
                elif "sysrq" in ep:
                    findings["CRITICAL"].append(
                        f"🚨 {ns}/{pod_name}: Writable /proc/sysrq-trigger "
                        f"-- trigger kernel reboot, crash, or OOM kill [K8S-SEC-062]"
                    )
                elif "ld.so" in ep:
                    findings["CRITICAL"].append(
                        f"🚨 {ns}/{pod_name}: Writable {ep} "
                        f"-- LD_PRELOAD injection into every new process [K8S-SEC-062]"
                    )

        rc, out = _exec_in_pod(
            pod_name,
            ns,
            ["sh", "-c", "ls /dev/sda* /dev/vda* /dev/xvda* /dev/nvme* 2>/dev/null | head -5"],
            timeout=5,
        )
        if rc == 0 and out and out.strip():
            findings["CRITICAL"].append(
                f"🚨 {ns}/{pod_name}: Host block devices accessible: {out.strip().splitlines()[0]} "
                f"-- read/write entire host disk [K8S-SEC-063]"
            )

        rc, out = _exec_in_pod(
            pod_name,
            ns,
            ["sh", "-c", "mount 2>/dev/null | grep -E 'debugfs|tracefs' | head -2"],
            timeout=5,
        )
        if rc == 0 and out and out.strip():
            findings["HIGH"].append(
                f"⚠️  {ns}/{pod_name}: Debug filesystem mounted: {out.strip().splitlines()[0][:80]} "
                f"-- kernel debugging access"
            )

        rc, out = _exec_in_pod(pod_name, ns, ["sh", "-c", "dmesg 2>/dev/null | head -1"], timeout=5)
        if rc == 0 and out and out.strip() and "Permission denied" not in out:
            findings["MEDIUM"].append(
                f"⚠️  {ns}/{pod_name}: dmesg readable -- kernel addresses exposed for KASLR bypass"
            )

        rc, out = _exec_in_pod(
            pod_name,
            ns,
            [
                "sh",
                "-c",
                'test -w /sys/fs/cgroup/*/release_agent 2>/dev/null && echo "CGROUP_ESCAPE" || '
                'test -w /sys/fs/cgroup/release_agent 2>/dev/null && echo "CGROUP_ESCAPE" || echo ""',
            ],
            timeout=5,
        )
        if rc == 0 and "CGROUP_ESCAPE" in (out or ""):
            findings["CRITICAL"].append(
                f"🚨 {ns}/{pod_name}: Writable cgroup release_agent "
                f"-- classic container escape via notify_on_release [K8S-SEC-063]"
            )

        print("   [16/26] Checking for container runtime sockets...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name,
            ns,
            [
                "sh",
                "-c",
                "ls -la /var/run/docker.sock /var/run/crio/crio.sock /run/containerd/containerd.sock 2>/dev/null",
            ],
            timeout=5,
        )
        if rc == 0 and out and out.strip():
            findings["CRITICAL"].append(
                f"🚨 {ns}/{pod_name}: Container runtime socket accessible -- instant container escape [K8S-SEC-063]"
            )

        print("   [16/23] Checking kernel version...", file=sys.stderr)
        rc, out = _exec_in_pod(pod_name, ns, ["uname", "-r"], timeout=5)
        if rc == 0 and out and out.strip():
            findings["INFO"].append(
                f"ℹ️  {ns}/{pod_name}: Kernel version {out.strip()} -- check for container escape CVEs"
            )

        print("   [17/23] Scanning for exposed credentials...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name,
            ns,
            ["sh", "-c", "env | grep -iE 'pass|key|token|secret|cred|database|redis|mongo|postgres' | wc -l"],
            timeout=5,
        )
        if rc == 0 and out and out.strip():
            try:
                cred_count = int(out.strip())
                if cred_count > 0:
                    findings["HIGH"].append(
                        f"⚠️  {ns}/{pod_name}: {cred_count} credential-related environment variable(s) exposed inside container"
                    )
            except ValueError:
                pass

        # --- OpenShift / Container Runtime Specific Checks ---
        print("   [18/23] Checking SELinux context...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name, ns, ["sh", "-c", "cat /proc/self/attr/current 2>/dev/null || echo unknown"], timeout=5
        )
        if rc == 0 and out and out.strip():
            label = out.strip().rstrip("\x00")
            if "spc_t" in label:
                findings["CRITICAL"].append(
                    f"🚨 {ns}/{pod_name}: SELinux label is spc_t (super privileged container) -- full host access"
                )
            elif label and label != "unknown":
                findings["INFO"].append(f"ℹ️  {ns}/{pod_name}: SELinux context: {label}")

        print("   [19/23] Checking seccomp profile...", file=sys.stderr)
        rc, out = _exec_in_pod(pod_name, ns, ["sh", "-c", "grep Seccomp /proc/self/status 2>/dev/null"], timeout=5)
        if rc == 0 and out:
            for line in out.strip().splitlines():
                if "Seccomp:" in line:
                    mode = line.split(":")[-1].strip()
                    if mode == "0":
                        findings["HIGH"].append(
                            f"⚠️  {ns}/{pod_name}: Seccomp disabled (mode 0) -- all syscalls available for escape"
                        )
                    elif mode == "2":
                        findings["INFO"].append(f"ℹ️  {ns}/{pod_name}: Seccomp filter active (mode 2)")

        from kubectl_recon.constants import OC

        if OC != "oc":
            print("   [20/26] Checking AppArmor profile (vanilla K8s)...", file=sys.stderr)
            rc, out = _exec_in_pod(
                pod_name,
                ns,
                [
                    "sh",
                    "-c",
                    "cat /proc/self/attr/apparmor/current 2>/dev/null || echo n/a",
                ],
                timeout=5,
            )
            if rc == 0 and out:
                profile = out.strip()
                if profile == "unconfined" or "unconfined" in profile.lower():
                    findings["HIGH"].append(
                        f"⚠️  {ns}/{pod_name}: AppArmor profile is unconfined -- no mandatory access control"
                    )
                elif profile and profile != "n/a":
                    findings["INFO"].append(f"ℹ️  {ns}/{pod_name}: AppArmor profile: {profile[:60]}")

        print("   [21/26] Checking writable bind mounts without nosuid...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name,
            ns,
            [
                "sh",
                "-c",
                "mount 2>/dev/null | grep -v 'nosuid' | grep -E 'rw,|,rw ' | grep -v 'proc\\|sys\\|dev\\|tmpfs\\|cgroup' | head -5",
            ],
            timeout=5,
        )
        if rc == 0 and out and out.strip():
            findings["HIGH"].append(
                f"⚠️  {ns}/{pod_name}: Writable bind mount without nosuid -- SUID binary planting possible on host"
            )

        print("   [22/26] Checking host process visibility (hostPID)...", file=sys.stderr)
        rc, out = _exec_in_pod(pod_name, ns, ["sh", "-c", "ls /proc/*/cmdline 2>/dev/null | wc -l"], timeout=5)
        if rc == 0 and out and out.strip():
            try:
                proc_count = int(out.strip())
                if proc_count > 50:
                    findings["CRITICAL"].append(
                        f"🚨 {ns}/{pod_name}: {proc_count} host processes visible -- hostPID confirmed at runtime"
                    )
            except ValueError:
                pass

        print("   [23/26] Checking host network exposure...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name,
            ns,
            ["sh", "-c", "cat /proc/net/tcp 2>/dev/null | wc -l || echo 0"],
            timeout=5,
        )
        if rc == 0 and out and out.strip():
            try:
                tcp_count = int(out.strip())
                if tcp_count > 20:
                    findings["HIGH"].append(
                        f"⚠️  {ns}/{pod_name}: {tcp_count} TCP connections visible -- hostNetwork likely active"
                    )
            except ValueError:
                pass

        print("   [24/26] Checking SA token type...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name,
            ns,
            ["sh", "-c", "cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null | head -c 20"],
            timeout=5,
        )
        if rc == 0 and out and out.strip():
            token_preview = out.strip()
            if token_preview.startswith("eyJ"):
                findings["INFO"].append(f"ℹ️  {ns}/{pod_name}: SA token mounted (JWT format)")
            else:
                findings["INFO"].append(f"ℹ️  {ns}/{pod_name}: SA token mounted (bound/projected)")

        print("   [25/26] Checking CRI-O version...", file=sys.stderr)
        rc, out = _exec_in_pod(
            pod_name,
            ns,
            ["sh", "-c", "cat /proc/1/cgroup 2>/dev/null | head -3"],
            timeout=5,
        )
        if rc == 0 and out and out.strip():
            cgroup_info = out.strip()
            if "crio" in cgroup_info.lower():
                findings["INFO"].append(f"ℹ️  {ns}/{pod_name}: Container runtime: CRI-O (OpenShift)")
            elif "containerd" in cgroup_info.lower():
                findings["INFO"].append(f"ℹ️  {ns}/{pod_name}: Container runtime: containerd")
            elif "docker" in cgroup_info.lower():
                findings["INFO"].append(f"ℹ️  {ns}/{pod_name}: Container runtime: Docker")

    except Exception as e:
        print(f"   ❌ Active recon error: {e}", file=sys.stderr)
        return "", findings, f"Active recon error: {str(e)[:100]}"
    finally:
        print(f"\n   🧹 Cleaning up recon pod '{pod_name}'...", file=sys.stderr)
        if _client_delete_pod(pod_name, ns):
            print("   ✅ Recon pod deleted", file=sys.stderr)
        else:
            print(f"   ⚠️  Could not delete pod '{pod_name}' in '{ns}' — clean up manually", file=sys.stderr)

    num_checks = 11 if operator_info else 8
    total = sum(len(v) for v in findings.values())
    summary = "--- ACTIVE RECON RESULTS ---\n"
    summary += f"Pod: {pod_name} in {ns} (image: {image})\n"
    summary += f"Checks: {num_checks} executed\n"
    if total:
        summary += f"Found {total} active recon finding(s)\n"
    else:
        summary += "No active recon issues found\n"

    return summary, findings, None
