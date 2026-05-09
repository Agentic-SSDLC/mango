"""Tests for compliance context building."""

from kubectl_recon.analysis.compliance import build_compliance_context, get_compliance_context


class TestGetComplianceContext:
    def test_known_control(self):
        ref = get_compliance_context("AC-6")
        assert ref is not None
        assert ref["framework"] == "NIST 800-53"
        assert "Least Privilege" in ref["title"]
        assert "url" in ref

    def test_sub_control(self):
        ref = get_compliance_context("AC-6(10)")
        assert ref is not None
        assert "Prohibit" in ref["title"]

    def test_unknown_control(self):
        ref = get_compliance_context("FAKE-999")
        assert ref is None

    def test_base_control_fallback(self):
        ref = get_compliance_context("SC-7(5)")
        assert ref is not None
        assert "Deny by Default" in ref["title"]


class TestBuildComplianceContext:
    def test_with_findings(self):
        findings = {
            "CRITICAL": ["🚨 ns/pod: PRIVILEGED container"],
            "IMPORTANT": [],
            "MODERATE": [],
            "LOW": [],
            "INFO": [],
        }
        context = build_compliance_context(findings)
        assert "K8S-SEC-001" in context
        assert "PrivilegedContainer" in context
        assert "csf.tools" in context

    def test_without_findings(self):
        context = build_compliance_context()
        assert "K8S-SEC-001" in context
        assert len(context) > 500

    def test_filters_to_relevant_rules(self):
        findings = {
            "CRITICAL": ["🚨 ns/pod: Uses HOST NETWORK"],
            "IMPORTANT": [],
            "MODERATE": [],
            "LOW": [],
            "INFO": [],
        }
        context = build_compliance_context(findings)
        assert "K8S-SEC-002" in context
        # Should not include unrelated rules
        lines = [l for l in context.split("\n") if l.startswith("**K8S-SEC-")]
        assert len(lines) < 5
