"""Tests for SARIF output conversion."""

from kubectl_recon.output.sarif import convert_to_sarif


class TestConvertToSarif:
    def test_empty_findings(self):
        result = convert_to_sarif({}, "", "test")
        assert result["version"] == "2.1.0"
        assert "$schema" in result
        assert len(result["runs"]) == 1
        assert result["runs"][0]["results"] == []

    def test_findings_converted(self):
        findings = {
            "CRITICAL": ["🚨 ns/pod[c]: PRIVILEGED container - test"],
            "HIGH": [],
            "MEDIUM": [],
            "LOW": [],
            "INFO": [],
        }
        result = convert_to_sarif(findings, "", "Namespace: test")
        assert len(result["runs"][0]["results"]) == 1

        r = result["runs"][0]["results"][0]
        assert r["ruleId"] == "K8S-SEC-001"
        assert r["level"] == "error"
        assert "logicalLocations" in r["locations"][0]

    def test_rules_have_compliance(self):
        result = convert_to_sarif({}, "", "test")
        rules = result["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) > 30

        for rule in rules:
            if "compliance" in rule.get("properties", {}):
                comp = rule["properties"]["compliance"]
                assert "nist_800_53" in comp
                assert "fedramp" in comp

    def test_tool_version(self):
        from kubectl_recon.constants import VERSION

        result = convert_to_sarif({}, "", "test")
        driver = result["runs"][0]["tool"]["driver"]
        assert driver["name"] == "kubectl-recon"
        assert driver["version"] == VERSION

    def test_metadata_included(self):
        meta = {"scanner": "test", "scan_start": "2026-01-01"}
        result = convert_to_sarif({}, "", "test", scan_metadata=meta)
        props = result["runs"][0]["properties"]
        assert "scanMetadata" in props

    def test_severity_mapping(self):
        findings = {
            "CRITICAL": ["🚨 ns/pod: PRIVILEGED container"],
            "HIGH": ["⚠️  ns/pod: Running as ROOT (UID 0)"],
            "MEDIUM": ["⚠️  ns/pod: No resource LIMITS set"],
            "LOW": ["ℹ️  ns/pod: No liveness probe"],
            "INFO": [],
        }
        result = convert_to_sarif(findings, "", "test")
        levels = {r["level"] for r in result["runs"][0]["results"]}
        assert "error" in levels
        assert "warning" in levels or "note" in levels
