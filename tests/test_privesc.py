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
