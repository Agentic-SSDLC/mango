"""Tests for post-exploitation persistence mechanism testing."""

from tests.mock_cluster import mock_cluster


class TestRBACPersistence:
    def test_sa_can_create_crb(self, mock_cluster):
        from kubectl_recon.scanners.persistence import _check_rbac_persistence

        result = _check_rbac_persistence("vuln-operator-sa", "vuln-operator")
        assert result["can_persist"] is True
        assert result["rule_id"] == "K8S-SEC-056"
        assert result["mechanism"] == "RBAC Persistence"
        assert result["severity"] == "CRITICAL"
        assert any("yes" in e for e in result["evidence"])

    def test_result_structure(self, mock_cluster):
        from kubectl_recon.scanners.persistence import _check_rbac_persistence

        result = _check_rbac_persistence("default", "default")
        assert "mechanism" in result
        assert "rule_id" in result
        assert "sa" in result
        assert "can_persist" in result
        assert "evidence" in result
        assert "severity" in result


class TestWebhookInjection:
    def test_sa_can_create_webhooks(self, mock_cluster):
        from kubectl_recon.scanners.persistence import _check_webhook_injection

        result = _check_webhook_injection("vuln-operator-sa", "vuln-operator")
        assert result["can_persist"] is True
        assert result["rule_id"] == "K8S-SEC-057"
        assert result["severity"] == "CRITICAL"

    def test_result_has_evidence(self, mock_cluster):
        from kubectl_recon.scanners.persistence import _check_webhook_injection

        result = _check_webhook_injection("vuln-operator-sa", "vuln-operator")
        assert len(result["evidence"]) > 0


class TestSubscriptionTampering:
    def test_sa_can_modify_subscription(self, mock_cluster):
        from kubectl_recon.scanners.persistence import _check_subscription_tampering

        result = _check_subscription_tampering("vuln-operator-sa", "vuln-operator")
        assert result["rule_id"] == "K8S-SEC-058"
        assert result["severity"] == "HIGH"
        assert isinstance(result["can_persist"], bool)


class TestHostPathPersistence:
    def test_writable_hostpath_detected(self, mock_cluster):
        from kubectl_recon.scanners.operator import discover_operator
        from kubectl_recon.scanners.persistence import _check_hostpath_persistence

        info = discover_operator("vuln-operator")
        info["all_namespaces"] = ["vuln-operator"]
        result = _check_hostpath_persistence(info)
        assert result["rule_id"] == "K8S-SEC-059"
        assert result["can_persist"] is True
        assert any("CONFIRMED" in e for e in result["evidence"])

    def test_result_structure(self, mock_cluster):
        from kubectl_recon.scanners.persistence import _check_hostpath_persistence

        info = {"namespace": "vuln-operator", "all_namespaces": ["vuln-operator"]}
        result = _check_hostpath_persistence(info)
        assert "mechanism" in result
        assert "rule_id" in result
        assert "evidence" in result


class TestPersistenceIntegration:
    def test_full_persistence_scan(self, mock_cluster):
        from kubectl_recon.scanners.operator import discover_operator
        from kubectl_recon.scanners.persistence import test_persistence_mechanisms

        info = discover_operator("vuln-operator")
        info["all_namespaces"] = ["vuln-operator", "vuln-workloads"]
        result = test_persistence_mechanisms(info, dry_run=True)

        assert "persistence_checks" in result
        assert "findings" in result
        assert "summary" in result
        assert result["summary"]["total_checks"] == 4
        assert result["summary"]["persistence_possible"] > 0

    def test_findings_populated(self, mock_cluster):
        from kubectl_recon.scanners.operator import discover_operator
        from kubectl_recon.scanners.persistence import test_persistence_mechanisms

        info = discover_operator("vuln-operator")
        info["all_namespaces"] = ["vuln-operator"]
        result = test_persistence_mechanisms(info, dry_run=True)

        has_findings = any(result["findings"][sev] for sev in result["findings"])
        assert has_findings

    def test_persistence_in_report(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": ["finding"], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
        persistence = {
            "persistence_checks": [
                {
                    "mechanism": "RBAC Persistence",
                    "rule_id": "K8S-SEC-056",
                    "sa": "ns/sa",
                    "can_persist": True,
                    "evidence": ["auth can-i create clusterrolebindings = yes"],
                    "severity": "CRITICAL",
                }
            ],
            "summary": {"total_checks": 1, "persistence_possible": 1, "mitigated": 0},
        }
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, persistence_results=persistence)
        assert "## Persistence Mechanism Testing" in report
        assert "RBAC Persistence" in report
        assert "1/1" in report


class TestRemediationValidation:
    def test_finds_fixed_findings(self):
        from kubectl_recon.analysis.remediation import compare_with_baseline

        baseline = {
            "findings": [
                {"rule_id": "K8S-SEC-001", "severity": "CRITICAL", "namespace": "ns", "pod": "pod-abc12"},
                {"rule_id": "K8S-SEC-002", "severity": "CRITICAL", "namespace": "ns", "pod": "pod-abc12"},
            ],
            "metadata": {"scan_start": "2026-01-01"},
        }
        current = [
            {"rule_id": "K8S-SEC-002", "severity": "CRITICAL", "namespace": "ns", "pod": "pod-def34"},
        ]
        result = compare_with_baseline(current, baseline)
        assert result["summary"]["fixed_count"] == 1
        assert result["summary"]["unchanged_count"] == 1

    def test_finds_new_findings(self):
        from kubectl_recon.analysis.remediation import compare_with_baseline

        baseline = {"findings": [], "metadata": {"scan_start": "2026-01-01"}}
        current = [{"rule_id": "K8S-SEC-001", "severity": "HIGH", "namespace": "ns", "pod": "pod-1"}]
        result = compare_with_baseline(current, baseline)
        assert result["summary"]["new_count"] == 1
        assert result["summary"]["fixed_count"] == 0

    def test_unchanged_findings(self):
        from kubectl_recon.analysis.remediation import compare_with_baseline

        finding = {"rule_id": "K8S-SEC-001", "severity": "HIGH", "namespace": "ns", "pod": "pod-abc12"}
        baseline = {"findings": [finding], "metadata": {"scan_start": "2026-01-01"}}
        result = compare_with_baseline([finding], baseline)
        assert result["summary"]["unchanged_count"] == 1

    def test_severity_summary(self):
        from kubectl_recon.analysis.remediation import compare_with_baseline

        baseline = {
            "findings": [
                {"rule_id": "K8S-SEC-001", "severity": "CRITICAL", "namespace": "ns", "pod": "pod-1"},
            ],
            "metadata": {"scan_start": "2026-01-01"},
        }
        result = compare_with_baseline([], baseline)
        assert result["summary"]["by_severity"]["fixed"]["CRITICAL"] == 1

    def test_pod_hash_matching(self):
        from kubectl_recon.analysis.remediation import compare_with_baseline

        baseline = {
            "findings": [
                {"rule_id": "K8S-SEC-001", "severity": "CRITICAL", "namespace": "ns", "pod": "app-abc12-xyz99"},
            ],
            "metadata": {"scan_start": "2026-01-01"},
        }
        current = [
            {"rule_id": "K8S-SEC-001", "severity": "CRITICAL", "namespace": "ns", "pod": "app-def34-uvw88"},
        ]
        result = compare_with_baseline(current, baseline)
        assert result["summary"]["unchanged_count"] == 1
        assert result["summary"]["new_count"] == 0

    def test_remediation_in_report(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
        remediation = {
            "baseline_date": "2026-01-01",
            "comparison": {
                "fixed": [{"rule_id": "K8S-SEC-001", "severity": "CRITICAL", "message": "privileged container"}],
                "new": [],
                "unchanged": [],
            },
            "summary": {
                "fixed_count": 1,
                "new_count": 0,
                "unchanged_count": 0,
                "by_severity": {"fixed": {"CRITICAL": 1}, "new": {}},
            },
        }
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, remediation_results=remediation)
        assert "## Remediation Validation" in report
        assert "1 fixed" in report

    def test_empty_baseline(self):
        from kubectl_recon.analysis.remediation import compare_with_baseline

        baseline = {"findings": [], "metadata": {"scan_start": "2026-01-01"}}
        result = compare_with_baseline([], baseline)
        assert result["summary"]["fixed_count"] == 0
        assert result["summary"]["new_count"] == 0
        assert result["summary"]["unchanged_count"] == 0
