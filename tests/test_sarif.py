"""Tests for SARIF output conversion."""

import json

from kubectl_recon.output.sarif import convert_to_sarif, write_sarif_output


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
            "IMPORTANT": [],
            "MODERATE": [],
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
            "IMPORTANT": ["⚠️  ns/pod: Running as ROOT (UID 0)"],
            "MODERATE": ["⚠️  ns/pod: No resource LIMITS set"],
            "LOW": ["ℹ️  ns/pod: No liveness probe"],
            "INFO": [],
        }
        result = convert_to_sarif(findings, "", "test")
        levels = {r["level"] for r in result["runs"][0]["results"]}
        assert "error" in levels
        assert "warning" in levels or "note" in levels

    def test_log_findings_included(self):
        log_summary = (
            "Pods matching sensitive patterns:\n- Pod 'vuln-operator/vuln-pod': Matches ['AWS Access Key', 'password']"
        )
        result = convert_to_sarif({}, log_summary, "test")
        log_results = [r for r in result["runs"][0]["results"] if r["ruleId"] == "K8S-SEC-010"]
        assert len(log_results) == 1
        assert "vuln-operator" in log_results[0]["properties"]["namespace"]


class TestWriteSarifOutput:
    def test_write_to_file(self, tmp_path):
        sarif_data = convert_to_sarif(
            {"CRITICAL": ["🚨 ns/pod[c]: PRIVILEGED container"], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []},
            "",
            "test-ns",
        )
        output_file = tmp_path / "results.sarif"
        write_sarif_output(sarif_data, str(output_file))

        assert output_file.exists()
        with open(output_file) as f:
            loaded = json.load(f)
        assert loaded["version"] == "2.1.0"
        assert "$schema" in loaded
        assert len(loaded["runs"]) == 1
        assert len(loaded["runs"][0]["results"]) == 1
        assert loaded["runs"][0]["tool"]["driver"]["name"] == "kubectl-recon"

    def test_write_empty_findings(self, tmp_path):
        sarif_data = convert_to_sarif({}, "", "test")
        output_file = tmp_path / "empty.sarif"
        write_sarif_output(sarif_data, str(output_file))

        assert output_file.exists()
        with open(output_file) as f:
            loaded = json.load(f)
        assert loaded["runs"][0]["results"] == []

    def test_write_to_stdout_when_no_file(self, capsys):
        sarif_data = convert_to_sarif({}, "", "test")
        write_sarif_output(sarif_data, sarif_output_file=None)

        captured = capsys.readouterr()
        loaded = json.loads(captured.out)
        assert loaded["version"] == "2.1.0"

    def test_write_to_invalid_path_does_not_raise(self, tmp_path):
        sarif_data = convert_to_sarif({}, "", "test")
        bad_path = str(tmp_path / "nonexistent_dir" / "results.sarif")
        # Should print error to stderr but not raise
        write_sarif_output(sarif_data, bad_path)

    def test_file_contains_rules(self, tmp_path):
        sarif_data = convert_to_sarif({}, "", "test")
        output_file = tmp_path / "rules.sarif"
        write_sarif_output(sarif_data, str(output_file))

        with open(output_file) as f:
            loaded = json.load(f)
        rules = loaded["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) > 30
        rule_ids = {r["id"] for r in rules}
        assert "K8S-SEC-001" in rule_ids
        assert "K8S-SEC-010" in rule_ids
