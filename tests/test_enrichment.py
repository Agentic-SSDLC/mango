"""Tests for dynamic privesc enrichment — kernel CVE and GTFOBins."""

from tests.mock_cluster import mock_cluster


class TestKernelCVEMatching:
    def test_vulnerable_kernel_matches(self):
        from kubectl_recon.enrichment import match_kernel_cves

        cves = match_kernel_cves("5.15.0-1234.el8")
        assert len(cves) > 0
        cve_ids = [c["id"] for c in cves]
        assert "CVE-2022-0847" in cve_ids

    def test_patched_kernel_no_matches(self):
        from kubectl_recon.enrichment import match_kernel_cves

        cves = match_kernel_cves("6.12.0")
        dirty_pipe = [c for c in cves if c["id"] == "CVE-2022-0847"]
        assert len(dirty_pipe) == 0

    def test_old_kernel_matches_old_cves(self):
        from kubectl_recon.enrichment import match_kernel_cves

        cves = match_kernel_cves("4.19.0")
        cve_ids = [c["id"] for c in cves]
        assert "CVE-2020-14386" in cve_ids

    def test_invalid_kernel_returns_empty(self):
        from kubectl_recon.enrichment import match_kernel_cves

        assert match_kernel_cves("not-a-version") == []
        assert match_kernel_cves("") == []

    def test_cve_entries_have_required_fields(self):
        from kubectl_recon.enrichment import match_kernel_cves

        cves = match_kernel_cves("5.15.0")
        for cve in cves:
            assert "id" in cve
            assert "name" in cve
            assert "cvss" in cve
            assert "description" in cve


class TestGTFOBinsLookup:
    def test_known_suid_binary(self):
        from kubectl_recon.enrichment import match_gtfobins

        result = match_gtfobins("find")
        assert result is not None
        assert "technique" in result
        assert result["category"] == "shell"

    def test_known_binary_with_path(self):
        from kubectl_recon.enrichment import match_gtfobins

        result = match_gtfobins("/usr/bin/find")
        assert result is not None

    def test_unknown_binary(self):
        from kubectl_recon.enrichment import match_gtfobins

        assert match_gtfobins("not-a-real-binary") is None

    def test_passwd_is_info_category(self):
        from kubectl_recon.enrichment import match_gtfobins

        result = match_gtfobins("su")
        assert result is not None
        assert result["category"] == "info"

    def test_shell_vs_file_read_categories(self):
        from kubectl_recon.enrichment import match_gtfobins

        assert match_gtfobins("bash")["category"] == "shell"
        assert match_gtfobins("cat")["category"] == "file_read"

    def test_database_has_substantial_entries(self):
        from kubectl_recon.enrichment import GTFOBINS_SUID

        assert len(GTFOBINS_SUID) >= 80


class TestVersionParsing:
    def test_standard_version(self):
        from kubectl_recon.enrichment import _parse_kernel_version

        assert _parse_kernel_version("5.15.0-1234.el8") == (5, 15, 0)

    def test_version_with_suffix(self):
        from kubectl_recon.enrichment import _parse_kernel_version

        assert _parse_kernel_version("6.19.14-200.fc43.x86_64") == (6, 19, 14)

    def test_invalid_version(self):
        from kubectl_recon.enrichment import _parse_kernel_version

        assert _parse_kernel_version("not-a-version") is None


class TestOSVEnrichment:
    def test_osv_returns_empty_on_failure(self):
        from unittest.mock import patch

        from kubectl_recon.enrichment import enrich_from_osv

        with patch("urllib.request.urlopen", side_effect=Exception("network error")):
            result = enrich_from_osv("5.15.0")
            assert result == []


class TestEnrichmentInActiveRecon:
    def test_suid_enriched_with_gtfobins(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        all_text = " ".join(f for sev in findings.values() for f in sev)
        assert "GTFOBins" in all_text
        assert "find" in all_text.lower()

    def test_kernel_cve_detected(self, mock_cluster):
        from kubectl_recon.scanners.active import run_active_recon

        _, findings, _ = run_active_recon(namespace="vuln-operator")
        crit = " ".join(findings.get("CRITICAL", []))
        assert "CVE" in crit or "container escape" in crit.lower()
        assert "K8S-SEC-095" in crit

    def test_sarif_rule_defined(self):
        from kubectl_recon.constants import SARIF_RULE_NAMES

        assert "K8S-SEC-095" in SARIF_RULE_NAMES

    def test_finding_details_defined(self):
        from kubectl_recon.findings import FINDING_DETAILS

        assert "K8S-SEC-095" in FINDING_DETAILS

    def test_exploitability_defined(self):
        from kubectl_recon.exploitability import EXPLOITABILITY_MAP

        assert "K8S-SEC-095" in EXPLOITABILITY_MAP

    def test_compliance_defined(self):
        from kubectl_recon.compliance import COMPLIANCE_MAP

        assert "K8S-SEC-095" in COMPLIANCE_MAP
