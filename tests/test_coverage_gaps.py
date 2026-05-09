"""Tests to close coverage gaps in metadata, remediation, behavior, and persistence."""

from tests.mock_cluster import mock_cluster


class TestMetadataPlatformDetection:
    def test_collect_scan_metadata(self, mock_cluster):
        from types import SimpleNamespace

        from kubectl_recon.output.metadata import collect_scan_metadata

        args = SimpleNamespace(namespace="vuln-operator", all_namespaces=False)
        metadata = collect_scan_metadata(args, "2026-01-01T00:00:00Z")
        assert metadata["scanner"] == "kubectl-recon"
        assert metadata["scanner_version"] == "1.5.0"
        assert metadata["k8s_version"] == "1.34"
        assert metadata["node_count"] == 2
        assert metadata["scope"] == "namespace: vuln-operator"
        assert "managed_platform_note" in metadata

    def test_rosa_platform_detection(self, mock_cluster):
        from types import SimpleNamespace

        from kubectl_recon.output.metadata import collect_scan_metadata

        args = SimpleNamespace(namespace="default", all_namespaces=False)
        metadata = collect_scan_metadata(args, "2026-01-01T00:00:00Z")
        assert "ROSA" in metadata["platform"]
        assert "4.19.30" in metadata["platform_version"]
        assert "Managed control plane" in metadata["managed_platform_note"]

    def test_all_namespaces_scope(self, mock_cluster):
        from types import SimpleNamespace

        from kubectl_recon.output.metadata import collect_scan_metadata

        args = SimpleNamespace(namespace="default", all_namespaces=True)
        metadata = collect_scan_metadata(args, "2026-01-01T00:00:00Z")
        assert metadata["scope"] == "cluster-wide"

    def test_add_scan_stats(self):
        from kubectl_recon.output.metadata import add_scan_stats

        metadata = {}
        findings = {"CRITICAL": ["f1", "f2"], "IMPORTANT": ["f3"], "MODERATE": [], "LOW": [], "INFO": []}
        add_scan_stats(metadata, findings, ["ns1", "ns2"])
        assert metadata["total_findings"] == 3
        assert metadata["namespaces_scanned"] == 2
        assert metadata["findings_by_severity"]["CRITICAL"] == 2

    def test_add_scan_stats_empty(self):
        from kubectl_recon.output.metadata import add_scan_stats

        metadata = {}
        add_scan_stats(metadata)
        assert "total_findings" not in metadata

    def test_format_metadata_header_with_stats(self):
        from kubectl_recon.output.metadata import format_metadata_header

        metadata = {
            "scanner": "kubectl-recon",
            "scanner_version": "1.4.0",
            "scan_start": "2026-01-01",
            "scan_end": "2026-01-01",
            "k8s_version": "1.34",
            "node_count": 2,
            "scope": "test",
            "args": "--test",
            "namespaces_scanned": 3,
            "total_findings": 10,
        }
        header = format_metadata_header(metadata)
        assert "Namespaces Scanned" in header
        assert "Total Findings" in header
        assert "10" in header


class TestRemediationReverification:
    def test_reverify_rbac_finding(self, mock_cluster):
        from kubectl_recon.analysis.remediation import _reverify_fixed

        fixed = [
            {
                "rule_id": "K8S-SEC-030",
                "namespace": "vuln-operator",
                "pod": "pod-1",
                "message": "SA 'default' has access",
            },
        ]
        results = _reverify_fixed(fixed)
        assert len(results) == 1
        assert results[0]["status"] in ("CONFIRMED_FIXED", "STILL_PRESENT")

    def test_reverify_pod_spec_missing_pod(self, mock_cluster):
        from kubectl_recon.analysis.remediation import _reverify_fixed

        fixed = [
            {"rule_id": "K8S-SEC-001", "namespace": "vuln-operator", "pod": "nonexistent-pod"},
        ]
        results = _reverify_fixed(fixed)
        # Mock returns empty dict for unknown pods — reverify sees no privileged flag
        assert results[0]["status"] in ("CONFIRMED_FIXED", "NOT_VERIFIED")

    def test_reverify_pod_spec_checks_run(self, mock_cluster):
        from kubectl_recon.analysis.remediation import _reverify_fixed

        fixed = [
            {"rule_id": "K8S-SEC-001", "namespace": "vuln-operator", "pod": "vuln-operator-8484cbd976-dx7lv"},
        ]
        results = _reverify_fixed(fixed)
        assert results[0]["status"] in ("CONFIRMED_FIXED", "STILL_PRESENT")
        assert results[0]["evidence"] != ""

    def test_reverify_hostnetwork(self, mock_cluster):
        from kubectl_recon.analysis.remediation import _reverify_fixed

        fixed = [
            {"rule_id": "K8S-SEC-002", "namespace": "vuln-operator", "pod": "vuln-operator-8484cbd976-dx7lv"},
        ]
        results = _reverify_fixed(fixed)
        assert results[0]["status"] in ("CONFIRMED_FIXED", "STILL_PRESENT")

    def test_reverify_hostpid(self, mock_cluster):
        from kubectl_recon.analysis.remediation import _reverify_fixed

        fixed = [
            {"rule_id": "K8S-SEC-003", "namespace": "vuln-operator", "pod": "vuln-operator-8484cbd976-dx7lv"},
        ]
        results = _reverify_fixed(fixed)
        assert results[0]["status"] in ("CONFIRMED_FIXED", "STILL_PRESENT")

    def test_reverify_unverifiable_rule(self):
        from kubectl_recon.analysis.remediation import _reverify_fixed

        fixed = [
            {"rule_id": "K8S-SEC-007", "namespace": "ns", "pod": "pod-1"},
        ]
        results = _reverify_fixed(fixed)
        assert results[0]["status"] == "NOT_VERIFIED"

    def test_extract_sa_name(self):
        from kubectl_recon.analysis.remediation import _extract_sa_name

        assert _extract_sa_name({"message": "SA 'vuln-operator-sa' has access"}) == "vuln-operator-sa"
        assert _extract_sa_name({"message": "no sa here"}) is None


class TestBehaviorGaps:
    def test_correlate_audit_logs(self, mock_cluster):
        from kubectl_recon.analysis.behavior import correlate_audit_logs

        operator_info = {"namespace": "vuln-operator", "service_accounts": ["vuln-operator-sa"]}
        state_before = {"timestamp": 0}
        entries = correlate_audit_logs(operator_info, state_before, cr_name="test-cr")
        assert isinstance(entries, list)

    def test_correlate_audit_logs_no_cr(self, mock_cluster):
        from kubectl_recon.analysis.behavior import correlate_audit_logs

        operator_info = {"namespace": "vuln-operator", "service_accounts": ["vuln-operator-sa"]}
        state_before = {"timestamp": 0}
        entries = correlate_audit_logs(operator_info, state_before)
        assert isinstance(entries, list)

    def test_observe_multi_cr_behavior(self, mock_cluster):
        from kubectl_recon.analysis.behavior import observe_multi_cr_behavior

        operator_info = {
            "namespace": "vuln-operator",
            "all_namespaces": ["vuln-operator"],
        }
        result = observe_multi_cr_behavior(operator_info, ["cr-a", "cr-b"], "vuln-operator")
        assert "cr_resources" in result
        assert "shared_resources" in result
        assert "total_crs_tracked" in result
        assert result["total_crs_tracked"] == 2

    def test_analyze_operator_logs_mixed(self):
        from kubectl_recon.analysis.behavior import analyze_operator_logs

        logs = [
            "2026-01-01 Reconciling VulnApp test-cr",
            "2026-01-01 error: permission denied for namespace kube-system",
            "2026-01-01 creating deployment test-cr in namespace vuln-workloads",
            "2026-01-01 AKIAIOSFODNN7EXAMPLE leaked",
            "2026-01-01 normal log line with no interest",
        ]
        result = analyze_operator_logs(logs)
        assert len(result["reconciliation_triggers"]) >= 2
        assert len(result["errors"]) >= 1
        assert len(result["credential_access"]) >= 1
        assert len(result["api_references"]) >= 1
        assert "reconciliation event" in result["summary"]
        assert "error" in result["summary"]
        assert "credential" in result["summary"]


class TestPersistenceLiveTest:
    def test_live_test_crb(self, mock_cluster):
        from kubectl_recon.scanners.persistence import _live_test_crb

        result = _live_test_crb("vuln-operator-sa", "vuln-operator")
        assert "evidence" in result
        assert isinstance(result["evidence"], list)

    def test_live_test_webhook(self, mock_cluster):
        from kubectl_recon.scanners.persistence import _live_test_webhook

        result = _live_test_webhook()
        assert "evidence" in result
        assert isinstance(result["evidence"], list)

    def test_check_rbac_persistence_live(self, mock_cluster):
        from kubectl_recon.scanners.persistence import _check_rbac_persistence

        result = _check_rbac_persistence("vuln-operator-sa", "vuln-operator", dry_run=False)
        assert result["can_persist"] is True
        assert result["live_test"] is not None
        assert len(result["evidence"]) > 1

    def test_check_webhook_injection_live(self, mock_cluster):
        from kubectl_recon.scanners.persistence import _check_webhook_injection

        result = _check_webhook_injection("vuln-operator-sa", "vuln-operator", dry_run=False)
        assert result["can_persist"] is True
        assert result["live_test"] is not None


class TestEngagementGaps:
    def test_finding_transition_tracking(self):
        from kubectl_recon.engagement import EngagementState

        eng = EngagementState(path="/tmp/test-eng")
        eng.start_session(target="test", cluster_context={})
        eng.add_evidence([{"finding_id": "K8S-SEC-001", "status": "POTENTIAL"}])
        eng.end_session()

        eng.start_session(target="test", cluster_context={})
        new_evidence = [{"finding_id": "K8S-SEC-001", "status": "CONFIRMED"}]
        eng.track_evidence_transitions(new_evidence)
        assert len(eng.finding_transitions) == 1
        assert eng.finding_transitions[0]["from_status"] == "POTENTIAL"
        assert eng.finding_transitions[0]["to_status"] == "CONFIRMED"

    def test_agent_context_save_and_format(self):
        from kubectl_recon.engagement import EngagementState

        eng = EngagementState(path="/tmp/test-eng")
        eng.start_session(target="test", cluster_context={})
        eng.save_agent_context(
            {
                "summary": "Found critical RBAC issues",
                "key_findings": ["cluster-admin binding", "wildcard role"],
                "next_steps": ["verify with auth can-i", "test persistence"],
            }
        )
        output = eng.format_agent_context()
        assert "Prior Analysis Context" in output
        assert "cluster-admin binding" in output
        assert "test persistence" in output

    def test_agent_context_empty(self):
        from kubectl_recon.engagement import EngagementState

        eng = EngagementState(path="/tmp/test-eng")
        assert eng.format_agent_context() == ""

    def test_add_note(self):
        from kubectl_recon.engagement import EngagementState

        eng = EngagementState(path="/tmp/test-eng")
        eng.start_session(target="test", cluster_context={})
        eng.add_note("Engineering confirmed this is expected", author="Jon", category="accepted-risk")
        assert len(eng.notes) == 1
        assert eng.notes[0]["author"] == "Jon"
        assert eng.notes[0]["category"] == "accepted-risk"

    def test_notes_in_investigation_trail(self):
        from kubectl_recon.engagement import EngagementState

        eng = EngagementState(path="/tmp/test-eng")
        eng.start_session(target="test", cluster_context={})
        eng.add_note("Test note")
        eng.end_session()
        trail = eng.format_investigation_trail()
        assert "Test note" in trail
        assert "Engagement Notes" in trail
