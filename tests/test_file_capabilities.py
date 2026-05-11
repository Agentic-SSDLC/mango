"""Tests for file capabilities scanning (getcap).

Tests at three pyramid levels:
- Unit: classify rule mapping
- Component: scanner behavior against mock cluster
- Completeness: rule exists in all metadata maps
"""

from tests.mock_cluster import mock_cluster


class TestFileCapabilitiesDetection:
    """Component tests — scanner behavior against mock cluster."""

    def test_detects_setuid_file_capability(self, mock_cluster):
        """python3 with cap_setuid+ep should be CRITICAL."""
        from mango.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "K8S-SEC-101" in crit
        assert "cap_setuid" in crit.lower()
        assert "python3" in crit.lower()

    def test_finding_references_file_capabilities(self, mock_cluster):
        """Finding text should mention file capabilities, not container CapEff."""
        from mango.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "File capabilit" in all_text or "file capabilit" in all_text


class TestFileCapabilitiesNegative:
    """Negative tests — no false positives."""

    def test_no_finding_without_getcap_output(self):
        """If getcap returns empty, no K8S-SEC-101 finding."""
        import json
        from unittest.mock import patch

        def _mock_no_caps(cmd, **kwargs):
            import subprocess

            cmd_str = " ".join(str(c) for c in cmd)
            if "getcap" in cmd_str:
                return b""
            if "recon-ok" in cmd_str:
                return b"recon-ok\n"
            if "find / -perm -4000" in cmd_str:
                return b""
            if "CapEff" in cmd_str:
                return b"0000000000000000\n"
            if "uname" in cmd_str:
                return b"6.12.0\n"
            return b""

        with patch("subprocess.check_output", side_effect=_mock_no_caps):
            from mango.scanners.active import _run_privesc_on_pod

            findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
            _run_privesc_on_pod("test-pod", "test-ns", findings)
            all_text = " ".join(f for sev in findings.values() for f in sev)
            assert "K8S-SEC-101" not in all_text

    def test_safe_capabilities_not_flagged(self):
        """Benign caps like cap_net_bind_service should not trigger CRITICAL."""
        import json
        from unittest.mock import patch

        def _mock_safe_caps(cmd, **kwargs):
            import subprocess

            cmd_str = " ".join(str(c) for c in cmd)
            if "getcap" in cmd_str:
                return b"/usr/bin/some_binary cap_net_bind_service+ep\n"
            if "recon-ok" in cmd_str:
                return b"recon-ok\n"
            if "find / -perm -4000" in cmd_str:
                return b""
            if "CapEff" in cmd_str:
                return b"0000000000000000\n"
            if "uname" in cmd_str:
                return b"6.12.0\n"
            return b""

        with patch("subprocess.check_output", side_effect=_mock_safe_caps):
            from mango.scanners.active import _run_privesc_on_pod

            findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
            _run_privesc_on_pod("test-pod", "test-ns", findings)
            crit = " ".join(findings.get("CRITICAL", []))
            assert "K8S-SEC-101" not in crit


class TestFileCapabilitiesClassify:
    """Unit tests — classify rule mapping."""

    def test_classify_file_capabilities(self):
        from mango.output.classify import classify_finding

        assert classify_finding("File capabilities enabling privesc: cap_setuid") == "K8S-SEC-101"

    def test_classify_dangerous_file_capabilities(self):
        from mango.output.classify import classify_finding

        assert classify_finding("Dangerous file capabilities found") == "K8S-SEC-101"


class TestFileCapabilitiesCompleteness:
    """Completeness tests — rule exists in all metadata maps."""

    def test_sarif_rule_defined(self):
        from mango.constants import SARIF_RULE_NAMES

        assert "K8S-SEC-101" in SARIF_RULE_NAMES

    def test_finding_details_defined(self):
        from mango.findings import FINDING_DETAILS

        details = FINDING_DETAILS["K8S-SEC-101"]
        assert "title" in details
        assert "description" in details
        assert "attack" in details
        assert "remediation" in details
        assert "getcap" in details["remediation"].lower() or "setcap" in details["remediation"].lower()

    def test_exploitability_defined(self):
        from mango.exploitability import EXPLOITABILITY_MAP

        exp = EXPLOITABILITY_MAP["K8S-SEC-101"]
        assert "compromised_pod" in exp["perspectives"]
        assert exp["prerequisite"] == "pod_compromise"
        assert len(exp["pentester_note"]) > 0

    def test_compliance_map_defined(self):
        from mango.compliance import COMPLIANCE_MAP

        assert "K8S-SEC-101" in COMPLIANCE_MAP
        comp = COMPLIANCE_MAP["K8S-SEC-101"]
        assert "nist_800_53" in comp
        assert "fedramp" in comp

    def test_extra_frameworks_defined(self):
        from mango.compliance import _EXTRA_FRAMEWORKS

        assert "K8S-SEC-101" in _EXTRA_FRAMEWORKS
        extra = _EXTRA_FRAMEWORKS["K8S-SEC-101"]
        assert "pci_dss" in extra
        assert "hipaa" in extra
        assert "soc2" in extra
