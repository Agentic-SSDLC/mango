"""In-cluster active reconnaissance via ephemeral pod."""

import json
import random
import sys

from mango.client import delete_pod as _client_delete_pod
from mango.client import exec_in_pod as _exec_in_pod
from mango.client import get_json, run_pod, wait_for_pod
from mango.enrichment import enrich_from_osv, match_gtfobins, match_kernel_cves

DEFAULT_RECON_IMAGE = "alpine/curl:latest"

CAP_MAP = {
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

ESCAPE_CAPS = {"CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_SYS_RAWIO"}


def _get_target_pods(namespace, operator_info=None):
    """Discover target pods for privesc scanning via exec."""
    targets = []
    if operator_info:
        all_ns = operator_info.get("all_namespaces", [namespace])
        for ns in all_ns:
            for pod in get_json("pods", namespace=ns, extra_args=["--field-selector=status.phase=Running"]):
                name = pod.get("metadata", {}).get("name", "")
                if name:
                    targets.append({"name": name, "namespace": ns})
    else:
        for pod in get_json("pods", namespace=namespace, extra_args=["--field-selector=status.phase=Running"]):
            name = pod.get("metadata", {}).get("name", "")
            if name:
                targets.append({"name": name, "namespace": namespace})
    return targets


def _run_privesc_on_pod(target_pod, target_ns, findings, online_enrich=False):
    """Run privilege escalation checks inside a target pod via exec.

    Checks SUID binaries, capabilities, writable paths, escape vectors,
    runtime sockets, listening ports (ss), SELinux, seccomp, and more.
    """
    pod_id = f"{target_ns}/{target_pod}"

    # Test exec access first
    rc, out = _exec_in_pod(target_pod, target_ns, ["echo", "recon-ok"], timeout=5)
    if rc != 0 or "recon-ok" not in (out or ""):
        findings["INFO"].append(f"ℹ️  {pod_id}: Cannot exec into pod (no shell or RBAC denied)")
        return

    print(f"     Scanning {pod_id}...", file=sys.stderr)

    # SUID/SGID binaries (enriched via GTFOBins database)
    rc, out = _exec_in_pod(
        target_pod, target_ns, ["sh", "-c", "find / -perm -4000 -type f 2>/dev/null | head -20"], timeout=15
    )
    if rc == 0 and out and out.strip():
        suid_bins = [b.strip() for b in out.strip().splitlines() if b.strip()]
        enriched = []
        for b in suid_bins:
            gtfo = match_gtfobins(b)
            if gtfo and gtfo["category"] != "info":
                enriched.append((b, gtfo))
        if enriched:
            shell_bins = [(p, g) for p, g in enriched if g["category"] == "shell"]
            if shell_bins:
                details = ", ".join(f"{p.split('/')[-1]}" for p, _ in shell_bins[:5])
                findings["IMPORTANT"].append(
                    f"⚠️  {pod_id}: SUID binaries with GTFOBins shell exploits: {details} [K8S-SEC-060]"
                )
            else:
                details = ", ".join(f"{p.split('/')[-1]}" for p, _ in enriched[:5])
                findings["MODERATE"].append(
                    f"⚠️  {pod_id}: SUID binaries with GTFOBins exploits ({enriched[0][1]['category']}): {details} [K8S-SEC-060]"
                )
        elif suid_bins:
            findings["INFO"].append(f"ℹ️  {pod_id}: {len(suid_bins)} SUID binary(ies) found (none in GTFOBins)")

    # Effective capabilities
    rc, out = _exec_in_pod(
        target_pod, target_ns, ["sh", "-c", "grep CapEff /proc/self/status | awk '{print $NF}'"], timeout=5
    )
    if rc == 0 and out and out.strip():
        try:
            cap_hex = int(out.strip(), 16)
            dangerous_caps = [name for bit, name in CAP_MAP.items() if cap_hex & (1 << bit)]
            escape = [c for c in dangerous_caps if c in ESCAPE_CAPS]
            if escape:
                findings["CRITICAL"].append(
                    f"🚨 {pod_id}: Container escape capabilities: {', '.join(escape)} [K8S-SEC-061]"
                )
            elif dangerous_caps:
                findings["IMPORTANT"].append(
                    f"⚠️  {pod_id}: Dangerous effective capabilities: {', '.join(dangerous_caps[:8])} [K8S-SEC-061]"
                )
        except ValueError:
            pass

    # File capabilities (getcap — separate from container CapEff)
    rc, out = _exec_in_pod(
        target_pod, target_ns, ["sh", "-c", "getcap -r / 2>/dev/null | head -30"], timeout=10
    )
    if rc == 0 and out and out.strip():
        DANGEROUS_FILE_CAPS = {"cap_setuid", "cap_setgid", "cap_sys_admin", "cap_sys_ptrace",
                               "cap_sys_module", "cap_dac_override", "cap_dac_read_search",
                               "cap_fowner", "cap_chown", "cap_net_raw", "cap_net_admin"}
        dangerous_files = []
        for line in out.strip().splitlines():
            line_lower = line.lower()
            for cap in DANGEROUS_FILE_CAPS:
                if cap in line_lower:
                    dangerous_files.append(line.strip())
                    break
        if dangerous_files:
            escalation_caps = [f for f in dangerous_files if "cap_setuid" in f.lower() or "cap_sys_admin" in f.lower()]
            if escalation_caps:
                findings["CRITICAL"].append(
                    f"🚨 {pod_id}: File capabilities enabling privesc: "
                    f"{'; '.join(escalation_caps[:3])} [K8S-SEC-101]"
                )
            else:
                findings["IMPORTANT"].append(
                    f"⚠️  {pod_id}: Dangerous file capabilities: "
                    f"{'; '.join(dangerous_files[:3])} [K8S-SEC-101]"
                )

    # Writable auth files + persistence dirs
    rc, out = _exec_in_pod(
        target_pod,
        target_ns,
        [
            "sh",
            "-c",
            'for f in /etc/passwd /etc/shadow /etc/group /etc/sudoers; do test -w "$f" 2>/dev/null && echo "WRITABLE:$f"; done; '
            'for d in /etc/cron.d /etc/cron.daily /etc/sudoers.d /root/.ssh /var/spool/cron /etc/systemd/system; do test -w "$d" 2>/dev/null && echo "WRITABLE:$d"; done',
        ],
        timeout=5,
    )
    if rc == 0 and out and "WRITABLE:" in out:
        writable = [line.split("WRITABLE:")[1] for line in out.strip().splitlines() if "WRITABLE:" in line]
        privesc_files = [w for w in writable if w in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers")]
        persist_dirs = [w for w in writable if w not in privesc_files]
        if privesc_files:
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: Writable auth files: {', '.join(privesc_files)} -- add root user without password [K8S-SEC-062]"
            )
        if persist_dirs:
            findings["IMPORTANT"].append(
                f"⚠️  {pod_id}: Writable sensitive paths: {', '.join(persist_dirs)} -- persistence possible [K8S-SEC-062]"
            )

    # Escape vectors (core_pattern, sysrq, ld.so, cgroup, block devices, debugfs, dmesg)
    rc, out = _exec_in_pod(
        target_pod,
        target_ns,
        [
            "sh",
            "-c",
            "for f in /proc/sysrq-trigger /proc/sys/kernel/core_pattern /etc/ld.so.preload /etc/ld.so.conf; "
            'do test -w "$f" 2>/dev/null && echo "ESCAPE:$f"; done',
        ],
        timeout=5,
    )
    if rc == 0 and out and "ESCAPE:" in out:
        for line in out.strip().splitlines():
            if "ESCAPE:" not in line:
                continue
            ep = line.split("ESCAPE:")[1]
            if "core_pattern" in ep:
                findings["CRITICAL"].append(
                    f"🚨 {pod_id}: Writable /proc/sys/kernel/core_pattern -- execute as root on segfault [K8S-SEC-062]"
                )
            elif "sysrq" in ep:
                findings["CRITICAL"].append(
                    f"🚨 {pod_id}: Writable /proc/sysrq-trigger -- trigger kernel reboot/crash [K8S-SEC-062]"
                )
            elif "ld.so" in ep:
                findings["CRITICAL"].append(f"🚨 {pod_id}: Writable {ep} -- LD_PRELOAD injection [K8S-SEC-062]")

    rc, out = _exec_in_pod(
        target_pod,
        target_ns,
        ["sh", "-c", "ls /dev/sda* /dev/vda* /dev/xvda* /dev/nvme* 2>/dev/null | head -5"],
        timeout=5,
    )
    if rc == 0 and out and out.strip():
        findings["CRITICAL"].append(
            f"🚨 {pod_id}: Host block devices accessible: {out.strip().splitlines()[0]} -- read/write host disk [K8S-SEC-063]"
        )

    rc, out = _exec_in_pod(
        target_pod, target_ns, ["sh", "-c", "mount 2>/dev/null | grep -E 'debugfs|tracefs' | head -2"], timeout=5
    )
    if rc == 0 and out and out.strip():
        findings["IMPORTANT"].append(f"⚠️  {pod_id}: Debug filesystem mounted -- kernel debugging access")

    rc, out = _exec_in_pod(target_pod, target_ns, ["sh", "-c", "dmesg 2>/dev/null | head -1"], timeout=5)
    if rc == 0 and out and out.strip() and "Permission denied" not in out:
        findings["MODERATE"].append(f"⚠️  {pod_id}: dmesg readable -- kernel addresses exposed for KASLR bypass")

    rc, out = _exec_in_pod(
        target_pod,
        target_ns,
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
            f"🚨 {pod_id}: Writable cgroup release_agent -- classic container escape [K8S-SEC-063]"
        )

    # Container runtime sockets
    rc, out = _exec_in_pod(
        target_pod,
        target_ns,
        ["sh", "-c", "ls -la /var/run/docker.sock /var/run/crio/crio.sock /run/containerd/containerd.sock 2>/dev/null"],
        timeout=5,
    )
    if rc == 0 and out and out.strip():
        findings["CRITICAL"].append(
            f"🚨 {pod_id}: Container runtime socket accessible -- instant container escape [K8S-SEC-063]"
        )

    # Listening ports (ss/netstat — much better than nmap from outside)
    rc, out = _exec_in_pod(
        target_pod, target_ns, ["sh", "-c", "ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null || echo none"], timeout=5
    )
    if rc == 0 and out and out.strip() != "none" and "Local" in out:
        port_lines = [l for l in out.strip().splitlines() if "LISTEN" in l or ":" in l]
        if port_lines:
            findings["INFO"].append(f"ℹ️  {pod_id}: {len(port_lines)} listening port(s) detected via ss/netstat")

    # Kernel version + CVE correlation
    rc, out = _exec_in_pod(target_pod, target_ns, ["uname", "-r"], timeout=5)
    if rc == 0 and out and out.strip():
        kernel = out.strip()
        cves = match_kernel_cves(kernel)
        if online_enrich:
            osv_cves = enrich_from_osv(kernel)
            if osv_cves:
                cves.extend(osv_cves)
        if cves:
            top_cve = max(cves, key=lambda c: c["cvss"])
            source = " (+ OSV.dev)" if online_enrich else ""
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: Kernel {kernel} vulnerable to {len(cves)} container escape CVE(s) "
                f"— {top_cve['id']} ({top_cve['name']}, CVSS {top_cve['cvss']}){source} [K8S-SEC-095]"
            )
        else:
            findings["INFO"].append(f"ℹ️  {pod_id}: Kernel version {kernel} (no known container escape CVEs)")

    # Credential env vars
    rc, out = _exec_in_pod(
        target_pod,
        target_ns,
        ["sh", "-c", "env | grep -iE 'pass|key|token|secret|cred|database|redis|mongo|postgres' | wc -l"],
        timeout=5,
    )
    if rc == 0 and out and out.strip():
        try:
            cred_count = int(out.strip())
            if cred_count > 0:
                findings["IMPORTANT"].append(f"⚠️  {pod_id}: {cred_count} credential-related environment variable(s) exposed")
        except ValueError:
            pass

    # SA token type
    rc, out = _exec_in_pod(
        target_pod,
        target_ns,
        ["sh", "-c", "cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null | head -c 20"],
        timeout=5,
    )
    if rc == 0 and out and out.strip():
        if out.strip().startswith("eyJ"):
            findings["INFO"].append(f"ℹ️  {pod_id}: SA token mounted (JWT format)")
        else:
            findings["INFO"].append(f"ℹ️  {pod_id}: SA token mounted (bound/projected)")

    # SELinux context
    rc, out = _exec_in_pod(
        target_pod, target_ns, ["sh", "-c", "cat /proc/self/attr/current 2>/dev/null || echo unknown"], timeout=5
    )
    if rc == 0 and out and out.strip():
        label = out.strip().rstrip("\x00")
        if "spc_t" in label:
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: SELinux label is spc_t (super privileged container) -- full host access"
            )
        elif label and label != "unknown":
            findings["INFO"].append(f"ℹ️  {pod_id}: SELinux context: {label}")

    # Seccomp profile
    rc, out = _exec_in_pod(target_pod, target_ns, ["sh", "-c", "grep Seccomp /proc/self/status 2>/dev/null"], timeout=5)
    if rc == 0 and out:
        for line in out.strip().splitlines():
            if "Seccomp:" in line:
                mode = line.split(":")[-1].strip()
                if mode == "0":
                    findings["IMPORTANT"].append(
                        f"⚠️  {pod_id}: Seccomp disabled (mode 0) -- all syscalls available for escape"
                    )
                elif mode == "2":
                    findings["INFO"].append(f"ℹ️  {pod_id}: Seccomp filter active (mode 2)")

    # AppArmor (vanilla K8s only)
    from mango.constants import OC

    if OC != "oc":
        rc, out = _exec_in_pod(
            target_pod,
            target_ns,
            ["sh", "-c", "cat /proc/self/attr/apparmor/current 2>/dev/null || echo n/a"],
            timeout=5,
        )
        if rc == 0 and out:
            profile = out.strip()
            if "unconfined" in profile.lower():
                findings["IMPORTANT"].append(f"⚠️  {pod_id}: AppArmor profile is unconfined -- no mandatory access control")

    # Writable bind mounts without nosuid
    rc, out = _exec_in_pod(
        target_pod,
        target_ns,
        [
            "sh",
            "-c",
            "mount 2>/dev/null | grep -v 'nosuid' | grep -E 'rw,|,rw ' | grep -v 'proc\\|sys\\|dev\\|tmpfs\\|cgroup' | head -5",
        ],
        timeout=5,
    )
    if rc == 0 and out and out.strip():
        findings["IMPORTANT"].append(f"⚠️  {pod_id}: Writable bind mount without nosuid -- SUID binary planting possible")

    # Host process visibility (hostPID)
    rc, out = _exec_in_pod(target_pod, target_ns, ["sh", "-c", "ls /proc/*/cmdline 2>/dev/null | wc -l"], timeout=5)
    if rc == 0 and out and out.strip():
        try:
            if int(out.strip()) > 50:
                findings["CRITICAL"].append(
                    f"🚨 {pod_id}: {out.strip()} host processes visible -- hostPID confirmed at runtime"
                )
        except ValueError:
            pass

    # Host network (TCP connection count)
    rc, out = _exec_in_pod(
        target_pod, target_ns, ["sh", "-c", "cat /proc/net/tcp 2>/dev/null | wc -l || echo 0"], timeout=5
    )
    if rc == 0 and out and out.strip():
        try:
            if int(out.strip()) > 20:
                findings["IMPORTANT"].append(
                    f"⚠️  {pod_id}: {out.strip()} TCP connections visible -- hostNetwork likely active"
                )
        except ValueError:
            pass

    # Container runtime detection
    rc, out = _exec_in_pod(target_pod, target_ns, ["sh", "-c", "cat /proc/1/cgroup 2>/dev/null | head -3"], timeout=5)
    if rc == 0 and out and out.strip():
        cgroup = out.strip().lower()
        if "crio" in cgroup:
            findings["INFO"].append(f"ℹ️  {pod_id}: Container runtime: CRI-O (OpenShift)")
        elif "containerd" in cgroup:
            findings["INFO"].append(f"ℹ️  {pod_id}: Container runtime: containerd")
        elif "docker" in cgroup:
            findings["INFO"].append(f"ℹ️  {pod_id}: Container runtime: Docker")

    _hunt_credentials(target_pod, target_ns, findings)


def _hunt_credentials(target_pod, target_ns, findings):
    """Scan container filesystem for credential files, cloud configs, keys, and history."""
    from mango.evidence import get_collector

    pod_id = f"{target_ns}/{target_pod}"
    collector = get_collector()

    # Batch 1: Known credential file locations
    rc, out = _exec_in_pod(
        target_pod, target_ns,
        ["sh", "-c",
         'for f in '
         '$HOME/.aws/credentials $HOME/.aws/config '
         '/root/.aws/credentials /root/.aws/config '
         '$HOME/.azure/accessTokens.json $HOME/.azure/azureProfile.json '
         '$HOME/.config/gcloud/application_default_credentials.json '
         '$HOME/.kube/config /root/.kube/config '
         '$HOME/.pgpass /root/.pgpass '
         '$HOME/.my.cnf /root/.my.cnf '
         '$HOME/.mongorc.js /root/.mongorc.js '
         '$HOME/.docker/config.json /root/.docker/config.json '
         '$HOME/.npmrc /root/.npmrc '
         '$HOME/.pypirc /root/.pypirc '
         '; do test -f "$f" -a -r "$f" 2>/dev/null && echo "CRED:$f"; done'],
        timeout=5,
    )
    if rc == 0 and out and "CRED:" in out:
        cred_files = [line.split("CRED:")[1] for line in out.strip().splitlines() if "CRED:" in line]

        cloud_files = [f for f in cred_files if ".aws/" in f or ".azure/" in f or "gcloud/" in f]
        kube_files = [f for f in cred_files if ".kube/" in f]
        db_files = [f for f in cred_files if ".pgpass" in f or ".my.cnf" in f or ".mongorc" in f]
        registry_files = [f for f in cred_files if ".docker/" in f or ".npmrc" in f or ".pypirc" in f]

        if cloud_files:
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: Cloud credentials accessible: {', '.join(cloud_files)} [K8S-SEC-102]"
            )
            for cf in cloud_files:
                rc2, content = _exec_in_pod(target_pod, target_ns, ["head", "-c", "500", cf], timeout=3)
                if rc2 == 0 and content:
                    collector.record(
                        action=f"Credential hunt: cloud credentials at {cf}",
                        result=f"Cloud credential file readable in {pod_id}",
                        status="CONFIRMED", finding_id="K8S-SEC-102", source="credential_hunt",
                        sensitive_data={"path": cf, "type": "cloud_credential", "content": content.strip()},
                    )

        if kube_files:
            findings["IMPORTANT"].append(
                f"⚠️  {pod_id}: Kubeconfig accessible: {', '.join(kube_files)} — may contain other cluster access [K8S-SEC-102]"
            )

        if db_files:
            findings["IMPORTANT"].append(
                f"⚠️  {pod_id}: Database credential files accessible: {', '.join(db_files)} [K8S-SEC-107]"
            )

        if registry_files:
            findings["IMPORTANT"].append(
                f"⚠️  {pod_id}: Registry/package credential files accessible: {', '.join(registry_files)} [K8S-SEC-104]"
            )

    # Batch 2: Private keys and sensitive file discovery
    rc, out = _exec_in_pod(
        target_pod, target_ns,
        ["sh", "-c",
         'find / -maxdepth 4 \\( '
         '-name "id_rsa" -o -name "id_ed25519" -o -name "id_ecdsa" '
         '-o -name ".env" -o -name "application.yml" -o -name "application.yaml" '
         '-o -name "application.properties" -o -name "appsettings.json" '
         '-o -name "wp-config.php" -o -name ".bash_history" '
         '-o -name ".git" '
         '\\) -readable 2>/dev/null | grep -v /proc/ | head -15'],
        timeout=10,
    )
    if rc == 0 and out and out.strip():
        found = [f.strip() for f in out.strip().splitlines() if f.strip()]

        ssh_keys = [f for f in found if "id_rsa" in f or "id_ed25519" in f or "id_ecdsa" in f]
        app_configs = [f for f in found if ".env" in f.split("/")[-1] or "application." in f or "appsettings" in f or "wp-config" in f]
        histories = [f for f in found if ".bash_history" in f]
        git_dirs = [f for f in found if f.endswith(".git")]

        if ssh_keys:
            findings["CRITICAL"].append(
                f"🚨 {pod_id}: SSH private keys accessible: {', '.join(ssh_keys[:3])} — lateral movement risk [K8S-SEC-103]"
            )

        if app_configs:
            rc2, grep_out = _exec_in_pod(
                target_pod, target_ns,
                ["sh", "-c", f"grep -il 'password\\|secret\\|api.key\\|token\\|credential' {' '.join(app_configs[:5])} 2>/dev/null"],
                timeout=5,
            )
            if rc2 == 0 and grep_out and grep_out.strip():
                matched = [f.strip() for f in grep_out.strip().splitlines() if f.strip()]
                findings["IMPORTANT"].append(
                    f"⚠️  {pod_id}: App config with embedded credentials: {', '.join(matched[:3])} [K8S-SEC-104]"
                )
            elif app_configs:
                findings["MODERATE"].append(
                    f"⚠️  {pod_id}: Application config files accessible: {', '.join(app_configs[:3])} [K8S-SEC-104]"
                )

        if histories:
            rc2, hist_out = _exec_in_pod(
                target_pod, target_ns,
                ["sh", "-c", f"grep -icE 'password|token|secret|AKIA|curl.*-u ' {histories[0]} 2>/dev/null"],
                timeout=5,
            )
            if rc2 == 0 and hist_out and hist_out.strip():
                try:
                    match_count = int(hist_out.strip())
                    if match_count > 0:
                        findings["IMPORTANT"].append(
                            f"⚠️  {pod_id}: Shell history with {match_count} credential reference(s): {histories[0]} [K8S-SEC-105]"
                        )
                except ValueError:
                    pass

        if git_dirs:
            for gd in git_dirs[:3]:
                parent = gd.rsplit("/.git", 1)[0]
                rc2, url_out = _exec_in_pod(
                    target_pod, target_ns,
                    ["sh", "-c", f"cat {gd}/config 2>/dev/null | grep -i url | head -3"],
                    timeout=3,
                )
                if rc2 == 0 and url_out:
                    if "://" in url_out and "@" in url_out:
                        findings["CRITICAL"].append(
                            f"🚨 {pod_id}: Git repo with embedded credentials in remote URL at {parent} [K8S-SEC-106]"
                        )
                    else:
                        findings["IMPORTANT"].append(
                            f"⚠️  {pod_id}: Git repository accessible at {parent} — source code exposure [K8S-SEC-106]"
                        )

    # Batch 3: Mounted secrets inventory
    rc, out = _exec_in_pod(
        target_pod, target_ns,
        ["sh", "-c", "find /var/run/secrets/ -type f -readable 2>/dev/null | head -10"],
        timeout=5,
    )
    if rc == 0 and out and out.strip():
        secret_files = [f.strip() for f in out.strip().splitlines() if f.strip()]
        non_sa = [f for f in secret_files if "serviceaccount" not in f]
        if non_sa:
            findings["IMPORTANT"].append(
                f"⚠️  {pod_id}: {len(non_sa)} non-SA secret file(s) mounted: {', '.join(non_sa[:3])} [K8S-SEC-104]"
            )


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
    online_enrich=False,
):
    """Deploy an ephemeral recon pod and run active checks from inside the cluster."""
    findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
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
            findings["IMPORTANT"].append(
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
            findings["MODERATE"].append(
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
                findings["IMPORTANT"].append(f"⚠️  {ns}/{pod_name}: Kubelet read-only API accessible at {node_ip}:10255")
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
                findings["MODERATE"].append(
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
                    findings["IMPORTANT"].append(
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
                    findings["MODERATE"].append(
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
                                    findings["IMPORTANT"].append(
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
                    from mango.client import auth_can_i as _auth_can_i

                    can_create = _auth_can_i("create", resource)
                    if can_create:
                        findings["CRITICAL"].append(
                            f"🚨 {ns}/{pod_name}: Recon pod SA can CREATE {crd.get('kind', crd_name)} CRs "
                            f"-- Direct escalation to operator SA ({operator_info.get('service_accounts', ['?'])[0]})"
                        )

            # Check 10: Operator config writability
            num_checks += 1
            print(f"   [10/{num_checks + 1}] Testing operator config writability...", file=sys.stderr)
            from mango.client import auth_can_i as _auth_can_i

            if _auth_can_i("update", "configmaps", sa_namespace=ns):
                findings["IMPORTANT"].append(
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

        # --- Phase 2: Target Pod Privilege Escalation Checks ---
        # These run inside TARGET pods (operator, workloads), not the recon pod
        target_pods = _get_target_pods(ns, operator_info)
        if target_pods:
            print(f"\n   🔍 Phase 2: Privesc scanning {len(target_pods)} target pod(s)...", file=sys.stderr)
            for target in target_pods:
                _run_privesc_on_pod(target["name"], target["namespace"], findings, online_enrich=online_enrich)
        else:
            print("\n   ℹ️  No target pods found for privesc scanning", file=sys.stderr)

        # Privesc checks now run on target pods via _run_privesc_on_pod() above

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
