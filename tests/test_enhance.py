"""Tests for finding enhancement and policy checking."""

from kubectl_recon.analysis.enhance import check_fail_on_policy, enhance_offline_findings


class TestCheckFailOnPolicy:
    def test_no_findings_passes(self):
        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        should_fail, msg = check_fail_on_policy("CRITICAL", findings)
        assert not should_fail

    def test_critical_threshold_with_critical(self):
        findings = {"CRITICAL": ["finding1"], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        should_fail, msg = check_fail_on_policy("CRITICAL", findings)
        assert should_fail
        assert "1 CRITICAL" in msg

    def test_high_threshold_catches_critical(self):
        findings = {"CRITICAL": ["f1", "f2"], "IMPORTANT": ["f3"], "MODERATE": [], "LOW": [], "INFO": []}
        should_fail, msg = check_fail_on_policy("IMPORTANT", findings)
        assert should_fail
        assert "CRITICAL" in msg
        assert "IMPORTANT" in msg

    def test_medium_threshold_ignores_low(self):
        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": ["f1"], "INFO": []}
        should_fail, msg = check_fail_on_policy("MODERATE", findings)
        assert not should_fail

    def test_low_threshold_catches_everything(self):
        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": ["f1"], "INFO": []}
        should_fail, msg = check_fail_on_policy("LOW", findings)
        assert should_fail

    def test_log_summary_counts(self):
        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        log_summary = "- Pod 'ns/pod': Matches ['AWS Key']"
        should_fail, msg = check_fail_on_policy("CRITICAL", findings, log_summary)
        assert should_fail


class TestEnhanceOfflineFindings:
    def test_empty_findings(self):
        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        result = enhance_offline_findings(findings, verbose=True)
        assert result == ""

    def test_critical_findings_get_explanations(self):
        findings = {
            "CRITICAL": ["🚨 ns/pod: PRIVILEGED container - full access"],
            "IMPORTANT": [],
            "MODERATE": [],
            "LOW": [],
            "INFO": [],
        }
        result = enhance_offline_findings(findings, verbose=True)
        assert "Why this matters" in result
        assert "Quick fix" in result
        assert "Compliance" in result

    def test_non_verbose_skips_explanations(self):
        findings = {
            "CRITICAL": ["🚨 ns/pod: PRIVILEGED container - full access"],
            "IMPORTANT": [],
            "MODERATE": [],
            "LOW": [],
            "INFO": [],
        }
        result = enhance_offline_findings(findings, verbose=False)
        assert "Why this matters" not in result
