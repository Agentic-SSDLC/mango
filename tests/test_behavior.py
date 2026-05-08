"""Tests for operator behavior observation."""

from tests.mock_cluster import mock_cluster


class TestCaptureOperatorState:
    def test_captures_state(self, mock_cluster):
        from kubectl_recon.analysis.behavior import capture_operator_state
        from kubectl_recon.scanners.operator import discover_operator

        info = discover_operator("vuln-operator")
        info["all_namespaces"] = ["vuln-operator", "vuln-workloads"]
        info["deployment"] = "vuln-operator"

        state = capture_operator_state(info)
        assert "operator_pod" in state
        assert "resources_before" in state
        assert "events_before" in state
        assert "timestamp" in state
        assert "vuln-operator" in state["resources_before"]

    def test_captures_pod_names(self, mock_cluster):
        from kubectl_recon.analysis.behavior import capture_operator_state
        from kubectl_recon.scanners.operator import discover_operator

        info = discover_operator("vuln-operator")
        info["all_namespaces"] = ["vuln-operator"]
        info["deployment"] = "vuln-operator"

        state = capture_operator_state(info)
        resources = state["resources_before"]["vuln-operator"]
        assert "pod_names" in resources
        assert "deployment_names" in resources
        assert isinstance(resources["pod_names"], set)


class TestObserveOperatorBehavior:
    def test_no_changes_detected(self, mock_cluster):
        from kubectl_recon.analysis.behavior import capture_operator_state, observe_operator_behavior
        from kubectl_recon.scanners.operator import discover_operator

        info = discover_operator("vuln-operator")
        info["all_namespaces"] = ["vuln-operator"]
        info["deployment"] = "vuln-operator"

        state = capture_operator_state(info)
        observation = observe_operator_behavior(info, state)

        assert "new_resources" in observation
        assert "operator_log_diff" in observation
        assert "new_events" in observation
        assert "reconciliation_trace" in observation


class TestFormatBehaviorEvidence:
    def test_format_empty_observation(self):
        from kubectl_recon.analysis.behavior import format_behavior_evidence

        observation = {
            "new_resources": [],
            "operator_log_diff": [],
            "new_events": [],
            "reconciliation_trace": ["No observable changes detected within the observation window"],
        }
        evidence = format_behavior_evidence(observation)
        assert any("No observable changes" in e for e in evidence)

    def test_format_with_resources(self):
        from kubectl_recon.analysis.behavior import format_behavior_evidence

        observation = {
            "new_resources": [
                {
                    "kind": "Pod",
                    "name": "ns/test-pod",
                    "privileged": True,
                    "host_paths": ["/"],
                    "service_account": "default",
                }
            ],
            "operator_log_diff": ["2026-01-01 reconciling VulnApp", "2026-01-01 creating pod"],
            "new_events": [{"reason": "Created", "object": "Pod/test-pod", "message": "Created container"}],
            "reconciliation_trace": [
                "Operator pod generated 2 new log lines",
                "Created Pod 'ns/test-pod' [PRIVILEGED] [hostPath: /]",
                "Event: Created on Pod/test-pod",
            ],
        }
        evidence = format_behavior_evidence(observation)
        assert any("CONFIRMED" in e for e in evidence)
        assert any("PRIVILEGED" in e for e in evidence)
        assert any("OPERATOR LOGS" in e for e in evidence)
        assert any("CLUSTER EVENTS" in e for e in evidence)

    def test_format_with_log_truncation(self):
        from kubectl_recon.analysis.behavior import format_behavior_evidence

        observation = {
            "new_resources": [],
            "operator_log_diff": [f"line {i}" for i in range(15)],
            "new_events": [],
            "reconciliation_trace": ["Operator pod generated 15 new log lines"],
        }
        evidence = format_behavior_evidence(observation)
        assert any("5 more lines" in e for e in evidence)


class TestAnalyzeOperatorLogs:
    def test_detects_reconciliation_triggers(self):
        from kubectl_recon.analysis.behavior import analyze_operator_logs

        logs = [
            "2026-01-01T00:00:00Z Reconciling VulnApp recon-test",
            "2026-01-01T00:00:01Z Creating deployment recon-test",
            "2026-01-01T00:00:02Z Normal log line",
        ]
        result = analyze_operator_logs(logs)
        assert len(result["reconciliation_triggers"]) == 2
        assert "Reconciling" in result["reconciliation_triggers"][0]

    def test_detects_errors(self):
        from kubectl_recon.analysis.behavior import analyze_operator_logs

        logs = ["2026-01-01 error: permission denied", "2026-01-01 fatal: cannot connect"]
        result = analyze_operator_logs(logs)
        assert len(result["errors"]) == 2

    def test_detects_credentials(self):
        from kubectl_recon.analysis.behavior import analyze_operator_logs

        logs = ["2026-01-01 AKIAIOSFODNN7EXAMPLE found in env"]
        result = analyze_operator_logs(logs)
        assert len(result["credential_access"]) == 1
        assert "AWS Access Key" in result["credential_access"][0]

    def test_detects_api_references(self):
        from kubectl_recon.analysis.behavior import analyze_operator_logs

        logs = ["2026-01-01 creating deployment in namespace production"]
        result = analyze_operator_logs(logs)
        assert len(result["api_references"]) == 1

    def test_summary_with_triggers(self):
        from kubectl_recon.analysis.behavior import analyze_operator_logs

        logs = ["Reconciling VulnApp test-cr"]
        result = analyze_operator_logs(logs)
        assert "reconciliation event" in result["summary"]

    def test_summary_empty_logs(self):
        from kubectl_recon.analysis.behavior import analyze_operator_logs

        result = analyze_operator_logs([])
        assert result["summary"] == "no notable log activity"

    def test_summary_with_errors(self):
        from kubectl_recon.analysis.behavior import analyze_operator_logs

        logs = ["error: something failed"]
        result = analyze_operator_logs(logs)
        assert "error" in result["summary"]


class TestObserveOperatorBehaviorEnhanced:
    def test_new_keys_present(self, mock_cluster):
        from kubectl_recon.analysis.behavior import capture_operator_state, observe_operator_behavior
        from kubectl_recon.scanners.operator import discover_operator

        info = discover_operator("vuln-operator")
        info["all_namespaces"] = ["vuln-operator"]
        info["deployment"] = "vuln-operator"

        state = capture_operator_state(info)
        observation = observe_operator_behavior(info, state, cr_name="test-cr")

        assert "log_analysis" in observation
        assert "reconciliation_narrative" in observation
        assert "reconciliation_duration_s" in observation
        assert isinstance(observation["reconciliation_duration_s"], float)

    def test_narrative_includes_cr_name(self, mock_cluster):
        from kubectl_recon.analysis.behavior import capture_operator_state, observe_operator_behavior
        from kubectl_recon.scanners.operator import discover_operator

        info = discover_operator("vuln-operator")
        info["all_namespaces"] = ["vuln-operator"]
        info["deployment"] = "vuln-operator"
        info["crds_owned"] = [{"kind": "VulnApp", "name": "vulnapps.vuln.example.com"}]

        state = capture_operator_state(info)
        observation = observe_operator_behavior(info, state, cr_name="recon-test-privileged")

        assert "recon-test-privileged" in observation["reconciliation_narrative"]
        assert "VulnApp" in observation["reconciliation_narrative"]

    def test_narrative_without_cr_name(self, mock_cluster):
        from kubectl_recon.analysis.behavior import capture_operator_state, observe_operator_behavior
        from kubectl_recon.scanners.operator import discover_operator

        info = discover_operator("vuln-operator")
        info["all_namespaces"] = ["vuln-operator"]
        info["deployment"] = "vuln-operator"

        state = capture_operator_state(info)
        observation = observe_operator_behavior(info, state)
        assert isinstance(observation["reconciliation_narrative"], str)


class TestWebhookEffectiveness:
    def test_webhook_test_structure(self, mock_cluster):
        from kubectl_recon.analysis.behavior import test_webhook_effectiveness

        operator_info = {
            "namespace": "vuln-operator",
            "all_namespaces": ["vuln-operator", "vuln-workloads"],
        }
        crd_info = {"name": "vulnapps.vuln.example.com", "kind": "VulnApp"}

        results = test_webhook_effectiveness(operator_info, crd_info, [("privileged", True)])
        assert len(results) == 1
        assert "field" in results[0]
        assert "blocked" in results[0]
        assert "message" in results[0]
