"""Tests for constants and compliance mapping."""

from kubectl_recon.compliance import COMPLIANCE_MAP
from kubectl_recon.constants import SARIF_RULE_NAMES, SEVERITY_ORDER, VERSION
from kubectl_recon.security import DANGEROUS_CAPABILITIES, PERMISSIVE_SCCS, SENSITIVE_HOST_PATHS


class TestConstants:
    def test_version_format(self):
        parts = VERSION.split(".")
        assert len(parts) >= 2
        assert all(p.isdigit() for p in parts)

    def test_severity_order(self):
        assert SEVERITY_ORDER == ["LOW", "MODERATE", "IMPORTANT", "CRITICAL"]

    def test_dangerous_capabilities_not_empty(self):
        assert len(DANGEROUS_CAPABILITIES) > 5

    def test_sensitive_paths_not_empty(self):
        assert "/" in SENSITIVE_HOST_PATHS
        assert "/etc" in SENSITIVE_HOST_PATHS

    def test_permissive_sccs_has_privileged(self):
        assert "privileged" in PERMISSIVE_SCCS
        assert PERMISSIVE_SCCS["privileged"] == "CRITICAL"


class TestComplianceMap:
    def test_all_sarif_rules_have_compliance(self):
        for rule_id in SARIF_RULE_NAMES:
            if rule_id == "K8S-SEC-999":
                continue
            assert rule_id in COMPLIANCE_MAP, f"{rule_id} missing from COMPLIANCE_MAP"

    def test_compliance_has_nist_800_53(self):
        for rule_id, mapping in COMPLIANCE_MAP.items():
            assert "nist_800_53" in mapping, f"{rule_id} missing nist_800_53"

    def test_compliance_has_fedramp(self):
        for rule_id, mapping in COMPLIANCE_MAP.items():
            assert "fedramp" in mapping, f"{rule_id} missing fedramp"

    def test_sarif_rule_names_match_compliance(self):
        for rule_id in SARIF_RULE_NAMES:
            if rule_id != "K8S-SEC-999":
                assert rule_id in COMPLIANCE_MAP
