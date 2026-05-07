"""Tests for output formatting."""

from kubectl_recon.output.json_output import convert_to_json
from kubectl_recon.output.metadata import format_metadata_header


class TestConvertToJson:
    def test_empty_findings(self):
        result = convert_to_json({}, "", "test")
        assert result["summary"]["total"] == 0
        assert result["findings"] == []

    def test_findings_structure(self):
        findings = {
            "CRITICAL": ["🚨 ns/pod: PRIVILEGED container - test"],
            "HIGH": [],
            "MEDIUM": [],
            "LOW": [],
            "INFO": [],
        }
        result = convert_to_json(findings, "", "Namespace: test")
        assert result["summary"]["total"] == 1
        assert result["summary"]["by_severity"]["CRITICAL"] == 1
        assert len(result["findings"]) == 1

        f = result["findings"][0]
        assert f["severity"] == "CRITICAL"
        assert f["rule_id"] == "K8S-SEC-001"
        assert f["namespace"] == "ns"
        assert f["pod"] == "pod"
        assert "compliance" in f

    def test_compliance_has_fedramp(self):
        findings = {
            "CRITICAL": ["🚨 ns/pod: PRIVILEGED container"],
            "HIGH": [],
            "MEDIUM": [],
            "LOW": [],
            "INFO": [],
        }
        result = convert_to_json(findings, "", "test")
        f = result["findings"][0]
        assert "fedramp" in f["compliance"]
        assert "nist_800_53" in f["compliance"]

    def test_metadata_included(self):
        meta = {"scanner": "test", "scanner_version": "1.0"}
        result = convert_to_json({}, "", "test", scan_metadata=meta)
        assert result["metadata"]["scanner"] == "test"


class TestFormatMetadataHeader:
    def test_produces_markdown_table(self):
        meta = {
            "scanner": "kubectl-recon",
            "scanner_version": "1.1.0",
            "scan_start": "2026-01-01T00:00:00Z",
            "scan_end": "2026-01-01T00:00:01Z",
            "cluster_version": "1.34",
            "node_count": 2,
            "scope": "test",
            "args": "--offline-only",
        }
        result = format_metadata_header(meta)
        assert "| Scanner |" in result
        assert "kubectl-recon" in result
        assert "1.34" in result
