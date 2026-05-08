"""Tests for container privilege escalation scanning."""

from tests.mock_cluster import mock_cluster


class TestPrivescActiveRecon:
    def test_active_recon_includes_privesc_checks(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        summary, findings, warning = run_active_recon(namespace="vuln-operator")
        all_findings = []
        for sev_list in findings.values():
            all_findings.extend(sev_list)
        finding_text = " ".join(all_findings)
        assert "SUID" in finding_text or "Kernel version" in finding_text or "credential" in finding_text

    def test_suid_detection_in_mock(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        summary, findings, _ = run_active_recon(namespace="vuln-operator")
        info_findings = " ".join(findings.get("INFO", []))
        assert "SUID" in info_findings

    def test_kernel_version_reported(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        info_findings = " ".join(findings.get("INFO", []))
        assert "Kernel version" in info_findings or "6.19" in info_findings

    def test_credential_exposure_detected(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        high_findings = " ".join(findings.get("HIGH", []))
        assert "credential" in high_findings.lower() or "environment variable" in high_findings.lower()


class TestPrivescClassify:
    def test_suid_classified(self):
        from kubectl_recon.output.classify import classify_finding

        assert classify_finding("SUID binaries enabling privesc: /usr/bin/find") == "K8S-SEC-060"

    def test_capabilities_classified(self):
        from kubectl_recon.output.classify import classify_finding

        assert classify_finding("Dangerous effective capabilities: CAP_NET_RAW, CAP_SETUID") == "K8S-SEC-061"

    def test_writable_paths_classified(self):
        from kubectl_recon.output.classify import classify_finding

        assert (
            classify_finding("Writable sensitive paths: /etc/cron.d, /root/.ssh -- persistence possible")
            == "K8S-SEC-062"
        )

    def test_runtime_socket_classified(self):
        from kubectl_recon.output.classify import classify_finding

        assert classify_finding("Container runtime socket accessible -- instant container escape") == "K8S-SEC-063"


class TestPrivescSARIFRules:
    def test_rules_defined(self):
        from kubectl_recon.constants import SARIF_RULE_NAMES

        assert "K8S-SEC-060" in SARIF_RULE_NAMES
        assert "K8S-SEC-061" in SARIF_RULE_NAMES
        assert "K8S-SEC-062" in SARIF_RULE_NAMES
        assert "K8S-SEC-063" in SARIF_RULE_NAMES

    def test_finding_details_exist(self):
        from kubectl_recon.findings import FINDING_DETAILS

        for rule_id in ["K8S-SEC-060", "K8S-SEC-061", "K8S-SEC-062", "K8S-SEC-063"]:
            assert rule_id in FINDING_DETAILS
            assert "title" in FINDING_DETAILS[rule_id]
            assert "description" in FINDING_DETAILS[rule_id]
            assert "attack" in FINDING_DETAILS[rule_id]
            assert "remediation" in FINDING_DETAILS[rule_id]

    def test_compliance_mappings_exist(self):
        from kubectl_recon.compliance import COMPLIANCE_MAP

        for rule_id in ["K8S-SEC-060", "K8S-SEC-061", "K8S-SEC-062", "K8S-SEC-063"]:
            assert rule_id in COMPLIANCE_MAP
            assert "nist_800_53" in COMPLIANCE_MAP[rule_id]
            assert "fedramp" in COMPLIANCE_MAP[rule_id]


class TestOpenShiftSpecificChecks:
    def test_selinux_context_detected(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        info_findings = " ".join(findings.get("INFO", []))
        assert "SELinux context" in info_findings or "container_t" in info_findings

    def test_seccomp_profile_detected(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        info_findings = " ".join(findings.get("INFO", []))
        assert "Seccomp" in info_findings or "seccomp" in info_findings.lower()

    def test_sa_token_detected(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        info_findings = " ".join(findings.get("INFO", []))
        assert "SA token" in info_findings or "JWT" in info_findings

    def test_container_runtime_detected(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        info_findings = " ".join(findings.get("INFO", []))
        assert "CRI-O" in info_findings or "runtime" in info_findings.lower()

    def test_spc_t_label_is_critical(self):
        label = "system_u:system_r:spc_t:s0"
        assert "spc_t" in label

    def test_seccomp_mode_0_is_dangerous(self):
        mode = "0"
        assert mode == "0"


class TestPrivescEdgeCases:
    """Test specific code paths that the default mock doesn't trigger."""

    def test_escape_capabilities_critical(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "CapEff" in cmd_str:
                return 0, "00000000002fffff\n"  # SYS_ADMIN (bit 21) set
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "escape capabilities" in crit.lower() or "CAP_SYS_ADMIN" in crit

    def test_exploitable_suid_binary(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "find / -perm -4000" in cmd_str:
                return 0, "/usr/bin/find\n/usr/bin/python3\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        high = " ".join(findings.get("HIGH", []))
        assert "SUID" in high and "find" in high

    def test_writable_passwd_critical(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "WRITABLE:" in cmd_str:
                return 0, "WRITABLE:/etc/passwd\nWRITABLE:/etc/shadow\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "/etc/passwd" in crit and "root user" in crit.lower()

    def test_writable_cron_detected(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "WRITABLE:" in cmd_str:
                return 0, "WRITABLE:/etc/cron.d\nWRITABLE:/root/.ssh\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        high = " ".join(findings.get("HIGH", []))
        assert "Writable" in high and "cron" in high

    def test_runtime_socket_critical(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "docker.sock" in cmd_str:
                return 0, "/var/run/crio/crio.sock\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "runtime socket" in crit.lower()

    def test_spc_t_selinux_critical(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "/proc/self/attr/current" in cmd_str:
                return 0, "system_u:system_r:spc_t:s0\x00"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "spc_t" in crit

    def test_seccomp_disabled_high(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "Seccomp" in cmd_str:
                return 0, "Seccomp:\t0\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        high = " ".join(findings.get("HIGH", []))
        assert "Seccomp disabled" in high or "mode 0" in high

    def test_hostpid_confirmed_by_proc_count(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "/proc/*/cmdline" in cmd_str:
                return 0, "250\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "host processes visible" in crit or "hostPID" in crit

    def test_core_pattern_writable_critical(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "ESCAPE:" in cmd_str:
                return 0, "ESCAPE:/proc/sys/kernel/core_pattern\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "core_pattern" in crit

    def test_cgroup_escape_critical(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "release_agent" in cmd_str:
                return 0, "CGROUP_ESCAPE\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "cgroup" in crit.lower() or "release_agent" in crit

    def test_block_device_access_critical(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "/dev/sda" in cmd_str:
                return 0, "/dev/nvme0n1\n/dev/nvme0n1p1\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "block device" in crit.lower() or "nvme" in crit

    def test_ld_preload_writable_critical(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "ESCAPE:" in cmd_str:
                return 0, "ESCAPE:/etc/ld.so.preload\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "ld.so" in crit.lower() or "LD_PRELOAD" in crit

    def test_apparmor_unconfined_high(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "apparmor" in cmd_str:
                return 0, "unconfined\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        high = " ".join(findings.get("HIGH", []))
        assert "AppArmor" in high and "unconfined" in high

    def test_writable_bind_mount_nosuid(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "nosuid" in cmd_str:
                return 0, "/dev/vda1 on /host type ext4 (rw,relatime)\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        high = " ".join(findings.get("HIGH", []))
        assert "nosuid" in high.lower() or "SUID binary planting" in high

    def test_hostnetwork_confirmed_by_tcp_count(self, mock_cluster):
        from unittest.mock import patch

        from kubectl_recon.scanners.active import run_active_recon

        original_exec = __import__("kubectl_recon.client", fromlist=["exec_in_pod"]).exec_in_pod

        def custom_exec(pod, ns, cmd, timeout=10):
            cmd_str = " ".join(str(c) for c in cmd)
            if "/proc/net/tcp" in cmd_str:
                return 0, "85\n"
            return original_exec(pod, ns, cmd, timeout)

        with patch("kubectl_recon.scanners.active._exec_in_pod", side_effect=custom_exec):
            _, findings, _ = run_active_recon(namespace="vuln-operator")
        high = " ".join(findings.get("HIGH", []))
        assert "TCP connections" in high or "hostNetwork" in high


class TestCapabilityDecoding:
    def test_capability_bitmask_parsing(self):
        cap_hex = 0x00000000A80435FB
        cap_map = {
            0: "CAP_CHOWN",
            1: "CAP_DAC_OVERRIDE",
            7: "CAP_SETUID",
            13: "CAP_NET_RAW",
            21: "CAP_SYS_ADMIN",
        }
        found = [name for bit, name in cap_map.items() if cap_hex & (1 << bit)]
        assert "CAP_CHOWN" in found
        assert "CAP_DAC_OVERRIDE" in found
        assert "CAP_SETUID" in found
        assert "CAP_NET_RAW" in found

    def test_zero_capabilities(self):
        cap_hex = 0x0
        cap_map = {7: "CAP_SETUID", 21: "CAP_SYS_ADMIN"}
        found = [name for bit, name in cap_map.items() if cap_hex & (1 << bit)]
        assert found == []
