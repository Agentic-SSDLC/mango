"""Tests for verification logic (without cluster access)."""

from kubectl_recon.analysis.verify import (
    ACTIVE_RECON_CONFIRMED_RULES,
    POD_SPEC_VERIFIABLE_RULES,
    RBAC_VERIFIABLE_RULES,
    verify_findings,
)


class TestVerifyConstants:
    def test_active_recon_rules(self):
        assert "K8S-SEC-020" in ACTIVE_RECON_CONFIRMED_RULES
        assert "K8S-SEC-027" in ACTIVE_RECON_CONFIRMED_RULES

    def test_rbac_rules(self):
        assert "K8S-SEC-030" in RBAC_VERIFIABLE_RULES
        assert "K8S-SEC-031" in RBAC_VERIFIABLE_RULES

    def test_pod_spec_rules(self):
        assert "K8S-SEC-001" in POD_SPEC_VERIFIABLE_RULES
        assert "K8S-SEC-002" in POD_SPEC_VERIFIABLE_RULES


class TestVerifyFindings:
    def test_active_recon_auto_confirmed(self):
        findings = [
            {"rule_id": "K8S-SEC-020", "namespace": "ns", "pod": "p", "message": "Metadata service"},
            {"rule_id": "K8S-SEC-027", "namespace": "ns", "pod": "p", "message": "Unrestricted egress"},
        ]
        verified = verify_findings(findings)
        assert all(v["verification_status"] == "CONFIRMED" for v in verified)
        assert all("active recon" in v["verification_evidence"].lower() for v in verified)

    def test_config_findings_stay_potential(self):
        findings = [
            {"rule_id": "K8S-SEC-008", "namespace": "ns", "pod": "p", "message": "No resource limits"},
            {"rule_id": "K8S-SEC-007", "namespace": "ns", "pod": "p", "message": "Using latest tag"},
        ]
        verified = verify_findings(findings)
        assert all(v["verification_status"] == "POTENTIAL" for v in verified)

    def test_empty_findings(self):
        verified = verify_findings([])
        assert verified == []

    def test_all_findings_get_status(self):
        findings = [
            {"rule_id": "K8S-SEC-001", "namespace": "ns", "pod": "p", "message": "PRIVILEGED"},
            {"rule_id": "K8S-SEC-030", "namespace": "ns", "pod": "p", "message": "SA secret access"},
            {"rule_id": "K8S-SEC-020", "namespace": "ns", "pod": "p", "message": "Metadata"},
            {"rule_id": "K8S-SEC-999", "namespace": "ns", "pod": "p", "message": "Unknown"},
        ]
        verified = verify_findings(findings)
        assert len(verified) == 4
        assert all("verification_status" in v for v in verified)
        assert all("verification_evidence" in v for v in verified)
