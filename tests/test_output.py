"""Tests for output formatting."""

import json
from types import SimpleNamespace
from unittest.mock import patch

from kubectl_recon.output.json_output import convert_to_json, write_json_output
from kubectl_recon.output.metadata import format_metadata_header
from tests.mock_cluster import mock_cluster


class TestConvertToJson:
    def test_empty_findings(self):
        result = convert_to_json({}, "", "test")
        assert result["summary"]["total"] == 0
        assert result["findings"] == []

    def test_findings_structure(self):
        findings = {
            "CRITICAL": ["🚨 ns/pod: PRIVILEGED container - test"],
            "IMPORTANT": [],
            "MODERATE": [],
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
            "IMPORTANT": [],
            "MODERATE": [],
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

    def test_log_summary_parsed(self):
        """Log summary lines matching the pattern produce K8S-SEC-010 findings."""
        log_summary = (
            "- Pod 'vuln-operator/controller-abc': Matches [AWS Access Key, Generic Password/Token]\n"
            "- Pod 'standalone-pod': Matches [Private Key Header]\n"
            "Some other line that should be ignored\n"
        )
        result = convert_to_json({}, log_summary, "test")
        assert result["summary"]["total"] == 2
        rules = {f["rule_id"] for f in result["findings"]}
        assert rules == {"K8S-SEC-010"}
        # First finding should have namespace extracted from pod ref
        ns_pod = [(f["namespace"], f["pod"]) for f in result["findings"]]
        assert ("vuln-operator", "controller-abc") in ns_pod
        # Second finding has no namespace prefix, so namespace should be "unknown"
        assert ("unknown", "standalone-pod") in ns_pod

    def test_unparseable_finding_skipped(self):
        """Findings that don't match parse_finding_location are silently skipped."""
        findings = {
            "CRITICAL": ["This is not a valid finding format at all"],
            "IMPORTANT": [],
            "MODERATE": [],
            "LOW": [],
            "INFO": [],
        }
        result = convert_to_json(findings, "", "test")
        assert result["summary"]["total"] == 0


class TestFormatMetadataHeader:
    def test_produces_markdown_table(self):
        meta = {
            "scanner": "kubectl-recon",
            "scanner_version": "1.1.0",
            "scan_start": "2026-01-01T00:00:00Z",
            "scan_end": "2026-01-01T00:00:01Z",
            "k8s_version": "1.34",
            "node_count": 2,
            "scope": "test",
            "args": "--offline-only",
        }
        result = format_metadata_header(meta)
        assert "| Scanner |" in result
        assert "kubectl-recon" in result
        assert "1.34" in result


class TestWriteJsonOutput:
    """Tests for the write_json_output function covering file output, verify, and attack_paths."""

    def _make_args(self, json_output_file=None, verify=False, attack_paths=False):
        return SimpleNamespace(
            json_output_file=json_output_file,
            verify=verify,
            attack_paths=attack_paths,
        )

    def _sample_findings(self):
        return {
            "CRITICAL": ["🚨 ns/pod: PRIVILEGED container - test"],
            "IMPORTANT": [],
            "MODERATE": [],
            "LOW": [],
            "INFO": [],
        }

    def test_write_to_temp_file(self, tmp_path):
        """write_json_output writes valid JSON with expected structure to a file."""
        outfile = str(tmp_path / "report.json")
        args = self._make_args(json_output_file=outfile)
        findings = self._sample_findings()
        metadata = {"scanner": "kubectl-recon", "scan_start": "2026-01-01T00:00:00Z"}

        write_json_output(args, findings, "", "Namespace: test", metadata)

        with open(outfile) as f:
            data = json.load(f)

        assert "metadata" in data
        assert "findings" in data
        assert "summary" in data
        assert data["summary"]["total"] == 1
        assert data["metadata"]["scanner"] == "kubectl-recon"
        assert "scan_end" in data["metadata"]

    def test_write_to_stdout(self, capsys):
        """write_json_output prints JSON to stdout when json_output_file is None."""
        args = self._make_args(json_output_file=None)
        findings = self._sample_findings()
        metadata = {"scanner": "kubectl-recon", "scan_start": "2026-01-01T00:00:00Z"}

        write_json_output(args, findings, "", "test", metadata)

        captured = capsys.readouterr()
        data = json.loads(captured.out)
        assert data["summary"]["total"] == 1
        assert len(data["findings"]) == 1

    def test_write_with_verify(self, tmp_path, mock_cluster):
        """write_json_output with verify=True adds verification_summary."""
        outfile = str(tmp_path / "verified.json")
        args = self._make_args(json_output_file=outfile, verify=True)
        findings = self._sample_findings()
        metadata = {"scanner": "kubectl-recon", "scan_start": "2026-01-01T00:00:00Z"}

        write_json_output(args, findings, "", "test", metadata)

        with open(outfile) as f:
            data = json.load(f)

        assert "verification_summary" in data
        assert "confirmed" in data["verification_summary"]
        assert "potential" in data["verification_summary"]
        assert "total" in data["verification_summary"]
        assert data["verification_summary"]["total"] == len(data["findings"])
        # Each finding should now have verification_status
        for f in data["findings"]:
            assert "verification_status" in f

    def test_write_with_attack_paths(self, tmp_path, mock_cluster):
        """write_json_output with attack_paths=True adds attack_paths section."""
        from kubectl_recon.scanners.pods import scan_pod_security

        _, pod_findings, _ = scan_pod_security(namespace="vuln-operator")
        outfile = str(tmp_path / "attack_paths.json")
        args = self._make_args(json_output_file=outfile, attack_paths=True)
        metadata = {"scanner": "kubectl-recon", "scan_start": "2026-01-01T00:00:00Z"}

        write_json_output(args, pod_findings, "", "test", metadata)

        with open(outfile) as f:
            data = json.load(f)

        assert "attack_paths" in data
        assert isinstance(data["attack_paths"], list)
        assert len(data["attack_paths"]) > 0

    def test_write_oserror_prints_error(self, capsys):
        """write_json_output handles OSError gracefully when file path is invalid."""
        args = self._make_args(json_output_file="/nonexistent/dir/report.json")
        findings = self._sample_findings()
        metadata = {"scanner": "kubectl-recon", "scan_start": "2026-01-01T00:00:00Z"}

        write_json_output(args, findings, "", "test", metadata)

        captured = capsys.readouterr()
        assert "Error saving JSON file" in captured.err
