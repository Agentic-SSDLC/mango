"""Tests for structured markdown report formatter."""

from tests.mock_cluster import mock_cluster


class TestFormatFullReport:
    def test_produces_report_heading(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={
                "scanner": "kubectl-recon",
                "scanner_version": "1.1.0",
                "scan_start": "2026-01-01T00:00:00Z",
                "args": "test",
            },
            pod_security_findings=findings,
            namespace_info="vuln-operator",
        )
        assert report.startswith("# Security Audit Report")

    def test_includes_executive_summary(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "## Executive Summary" in report
        assert "Overall Risk Level" in report
        assert "CRITICAL" in report

    def test_includes_detailed_findings(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "## Detailed Findings" in report
        assert "### Privileged Container" in report
        assert "**Attack Scenario:**" in report
        assert "**Remediation:**" in report

    def test_findings_grouped_by_rule(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert report.count("### Privileged Container") == 1
        assert report.count("### Host Network Access") == 1

    def test_includes_yaml_examples(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "```yaml" in report
        assert "**Insecure Configuration:**" in report
        assert "**Secure Configuration:**" in report

    def test_includes_compliance_refs(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "**Compliance:**" in report
        assert "CIS:" in report
        assert "FedRAMP:" in report

    def test_includes_appendix(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "## Appendix" in report
        assert "### Checks Performed" in report
        assert "### Disclaimer" in report

    def test_includes_metadata_table(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        report = format_full_report(
            scan_metadata={
                "scanner": "kubectl-recon",
                "scanner_version": "1.1.0",
                "scan_start": "2026-01-01T00:00:00Z",
                "args": "test",
            },
            pod_security_findings=findings,
        )
        assert "## Scan Metadata" in report
        assert "kubectl-recon" in report

    def test_empty_findings_produces_report(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "# Security Audit Report" in report
        assert "Low" in report  # risk level


class TestOperatorMarkdown:
    def test_operator_report_markdown(self, mock_cluster):
        from kubectl_recon.scanners.operator import discover_operator, format_operator_report, map_operator_rbac

        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = []
        info["supply_chain"] = {}
        info["all_namespaces"] = ["vuln-operator"]

        report = format_operator_report(info, markdown=True)
        assert "## Operator Access Map" in report
        assert "| Property | Value |" in report
        assert "vuln-operator" in report

    def test_operator_report_ascii_default(self, mock_cluster):
        from kubectl_recon.scanners.operator import discover_operator, format_operator_report, map_operator_rbac

        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = []
        info["supply_chain"] = {}

        report = format_operator_report(info)
        assert "=" * 70 in report
        assert "OPERATOR ACCESS MAP" in report


class TestReconMarkdown:
    def test_recon_report_markdown(self, mock_cluster):
        from kubectl_recon.scanners.recon import format_recon_report, gather_recon_data

        recon = gather_recon_data(namespace="vuln-workloads")
        report = format_recon_report(recon, "vuln-workloads", markdown=True)
        assert "## Penetration Testing Reconnaissance Report" in report

    def test_recon_report_ascii_default(self, mock_cluster):
        from kubectl_recon.scanners.recon import format_recon_report, gather_recon_data

        recon = gather_recon_data(namespace="vuln-workloads")
        report = format_recon_report(recon, "vuln-workloads")
        assert "PENETRATION TESTING" in report


class TestFormatWithVerificationResults:
    def test_verified_findings_section_present(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        verified = [
            {
                "rule_id": "K8S-SEC-001",
                "message": "PRIVILEGED container detected in vuln-operator/vuln-pod",
                "verification_status": "CONFIRMED",
                "verification_evidence": "Container spec has privileged: true",
            },
            {
                "rule_id": "K8S-SEC-004",
                "message": "Running as ROOT (UID 0)",
                "verification_status": "POTENTIAL",
                "verification_evidence": "No runAsUser set",
            },
        ]
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            verified_findings=verified,
        )
        assert "## Verification Results" in report
        assert "1 CONFIRMED" in report
        assert "1 POTENTIAL" in report
        assert "K8S-SEC-001" in report
        assert "### Confirmed Findings" in report

    def test_no_verification_section_when_none(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            verified_findings=None,
        )
        assert "## Verification Results" not in report


class TestFormatWithAttackPaths:
    def test_attack_paths_section_present(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        paths = [
            {
                "title": "Container Escape via Privileged Pod",
                "risk": "Critical",
                "impact": "Full host compromise",
                "steps": [
                    "Exploit application vulnerability to get shell",
                    "Use privileged container to mount host filesystem",
                    "Escape to host node",
                ],
                "evidence": ["privileged: true", "hostPID: true"],
            },
            {
                "title": "Lateral Movement via SA Token",
                "risk": "High",
                "impact": "Cross-namespace access",
                "steps": ["Read mounted SA token", "Use token to access API"],
            },
        ]
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            attack_paths=paths,
        )
        assert "## Attack Paths" in report
        assert "Container Escape via Privileged Pod" in report
        assert "**Risk:** Critical" in report
        assert "**Impact:** Full host compromise" in report
        assert "1. Exploit application vulnerability" in report
        assert "privileged: true" in report
        assert "Lateral Movement via SA Token" in report

    def test_no_attack_paths_when_none(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            attack_paths=None,
        )
        assert "## Attack Paths" not in report


class TestFormatExploitResults:
    def test_exploit_results_in_report(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": ["🚨 ns/pod: PRIVILEGED container"], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        exploit_results = [
            {
                "success": True,
                "test_cr_name": "recon-test-privileged",
                "field_tested": "privileged",
                "field_value": True,
                "crd_kind": "VulnApp",
                "namespace": "vuln-workloads",
                "operator_sa": "vuln-operator-sa",
                "evidence": ["CREATED: VulnApp/recon-test-privileged", "CONFIRMED: Pod is PRIVILEGED"],
                "chain": "Created VulnApp -> operator created privileged pod -> CONFIRMED",
                "cleanup_status": "cleaned",
            }
        ]
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, exploit_results=exploit_results)
        assert "## Exploit Demonstration Results" in report
        assert "CONFIRMED" in report
        assert "VulnApp" in report
        assert "privileged" in report

    def test_dry_run_exploit_results(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        exploit_results = [
            {
                "success": False,
                "test_cr_name": "recon-test-image",
                "field_tested": "image",
                "field_value": "alpine:latest",
                "crd_kind": "VulnApp",
                "namespace": "vuln-workloads",
                "operator_sa": "vuln-operator-sa",
                "evidence": ["DRY RUN: Would create VulnApp"],
                "chain": "[DRY RUN] Create VulnApp with image=alpine:latest",
                "cleanup_status": "not started",
            }
        ]
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, exploit_results=exploit_results)
        assert "DRY RUN" in report

    def test_no_exploit_results_when_none(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, exploit_results=None)
        assert "## Exploit Demonstration Results" not in report


class TestFormatReconciliationTrace:
    def test_narrative_renders_as_numbered_steps(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": ["finding"], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        exploit_results = [
            {
                "success": True,
                "test_cr_name": "recon-test-privileged",
                "field_tested": "privileged",
                "field_value": True,
                "crd_kind": "VulnApp",
                "namespace": "vuln-workloads",
                "operator_sa": "vuln-operator-sa",
                "evidence": ["CONFIRMED: Pod is PRIVILEGED"],
                "chain": "old chain",
                "cleanup_status": "cleaned",
                "behavior": {
                    "reconciliation_narrative": (
                        "Operator received VulnApp CR 'recon-test-privileged' -> "
                        "operator created Deployment 'recon-test-privileged' -> "
                        "Deployment created Pod with privileged=true -> "
                        "CONFIRMED: Operator creates privileged workloads"
                    )
                },
            }
        ]
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, exploit_results=exploit_results)
        assert "Reconciliation Chain" in report
        assert "1. Operator received VulnApp" in report
        assert "2. operator created Deployment" in report

    def test_webhook_results_render_as_table(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        exploit_results = [
            {
                "success": False,
                "test_cr_name": "recon-test",
                "field_tested": "privileged",
                "field_value": True,
                "crd_kind": "VulnApp",
                "namespace": "ns",
                "operator_sa": "sa",
                "evidence": [],
                "chain": "chain",
                "cleanup_status": "cleaned",
                "webhook_results": [
                    {"field": "privileged", "value": True, "blocked": False, "message": "webhook did NOT block"},
                ],
            }
        ]
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, exploit_results=exploit_results)
        assert "Webhook Validation" in report
        assert "NOT BLOCKED" in report

    def test_security_context_renders_as_yaml(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        exploit_results = [
            {
                "success": True,
                "test_cr_name": "recon-test",
                "field_tested": "privileged",
                "field_value": True,
                "crd_kind": "VulnApp",
                "namespace": "ns",
                "operator_sa": "sa",
                "evidence": ["CONFIRMED"],
                "chain": "chain",
                "cleanup_status": "cleaned",
                "security_context": {
                    "privileged": True,
                    "host_network": True,
                    "host_pid": False,
                    "host_paths": ["/"],
                    "service_account": "vuln-operator-sa",
                    "image": "alpine:latest",
                    "node_name": "node-1",
                },
            }
        ]
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, exploit_results=exploit_results)
        assert "Created Pod Security Context" in report
        assert "privileged: true" in report
        assert "hostNetwork: true" in report
        assert "node: node-1" in report

    def test_backward_compatible_without_new_fields(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        exploit_results = [
            {
                "success": False,
                "test_cr_name": "recon-test",
                "field_tested": "image",
                "field_value": "alpine:latest",
                "crd_kind": "VulnApp",
                "namespace": "ns",
                "operator_sa": "sa",
                "evidence": ["DRY RUN: test"],
                "chain": "[DRY RUN] chain",
                "cleanup_status": "not started",
            }
        ]
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, exploit_results=exploit_results)
        assert "DRY RUN" in report
        assert "Webhook Validation" not in report
        assert "Created Pod Security Context" not in report


class TestFormatHypothesesInReport:
    def test_hypotheses_in_report(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": ["🚨 ns/pod: PRIVILEGED container"], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        hypotheses = [
            {
                "id": "H-003",
                "name": "Container Escape to Node",
                "description": "A privileged container can escape to the node.",
                "realistic_impact": "CRITICAL -- full node compromise",
                "test_actions": ["Call verify()", "Check if pod is exposed"],
                "priority": 1,
                "triggered_by": ["K8S-SEC-001", "K8S-SEC-006"],
            }
        ]
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, hypotheses=hypotheses)
        assert "## Investigation Hypotheses" in report
        assert "Container Escape to Node" in report
        assert "INVESTIGATE FIRST" in report

    def test_no_hypotheses_when_none(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        report = format_full_report(scan_metadata={}, pod_security_findings=findings, hypotheses=None)
        assert "## Investigation Hypotheses" not in report


class TestFormatLogSection:
    def test_log_section_with_sensitive_patterns(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        log_summary = (
            "Sensitive pattern matches found:\n"
            "- Pod 'vuln-operator/vuln-pod': Matches [AWS Access Key, Generic Password/Token]\n"
            "- Pod 'vuln-operator/api-pod': Matches [Private Key Header]\n"
        )
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            log_summary=log_summary,
        )
        assert "## Log Scan Results" in report
        assert "vuln-operator/vuln-pod" in report
        assert "AWS Access Key" in report
        assert "Private Key Header" in report
        assert "| Pod | Matched Patterns |" in report

    def test_log_section_alerts_in_executive_summary(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        log_summary = "Sensitive pattern matches found:\n- Pod 'ns/pod': Matches [password]\n"
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            log_summary=log_summary,
        )
        assert "Log Scan Alert" in report

    def test_no_log_section_when_empty(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            log_summary="",
        )
        assert "## Log Scan Results" not in report


class TestFormatEventSection:
    def test_event_section_with_warnings(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        event_summary = (
            "The following Warning events were detected in the cluster:\n"
            "---\n"
            "- [Warning] Pod/vuln-pod: BackOff restarting failed container\n"
            "- [Warning] Pod/scheduler-pod: FailedScheduling no nodes available\n"
            "---\n"
            "Recent Sample Events:\n"
            "- Back-off pulling image\n"
        )
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            event_summary=event_summary,
        )
        assert "## Cluster Event Analysis" in report
        assert "BackOff" in report
        assert "FailedScheduling" in report

    def test_event_backoff_in_executive_summary(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        event_summary = "---\nBackOff detected\n---"
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            event_summary=event_summary,
        )
        assert "Cluster Events" in report

    def test_no_event_section_when_empty(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            event_summary="",
        )
        assert "## Cluster Event Analysis" not in report


class TestFormatEmptyEverything:
    def test_completely_empty_scan(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            log_summary="",
            event_summary="",
            operator_info=None,
            target_brief_recon=None,
            namespace_info="",
            verified_findings=None,
            attack_paths=None,
        )
        assert "# Security Audit Report" in report
        assert "## Executive Summary" in report
        assert "**0 findings**" in report
        assert "Low" in report  # risk level should be low
        assert "## Appendix" in report
        assert "## Verification Results" not in report
        assert "## Attack Paths" not in report
        assert "## Log Scan Results" not in report
        assert "## Cluster Event Analysis" not in report

    def test_empty_scan_has_methodology(self):
        from kubectl_recon.output.markdown import format_full_report

        findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
        )
        assert "### Checks Performed" in report
        assert "No checks were performed" in report

    def test_none_findings_handled(self):
        from kubectl_recon.output.markdown import format_full_report

        report = format_full_report(
            scan_metadata={},
            pod_security_findings=None,
        )
        assert "# Security Audit Report" in report
        assert "## Executive Summary" in report


class TestFullReportWithOperator:
    def test_operator_in_full_report(self, mock_cluster):
        from kubectl_recon.output.markdown import format_full_report
        from kubectl_recon.scanners.operator import discover_operator, map_operator_rbac
        from kubectl_recon.scanners.pods import scan_pod_security

        _, findings, _ = scan_pod_security(namespace="vuln-operator")
        info = discover_operator("vuln-operator")
        rbac = map_operator_rbac(info["service_accounts"], info["namespace"])
        info["rbac"] = rbac
        info["crds_owned"] = []
        info["supply_chain"] = {}
        info["all_namespaces"] = ["vuln-operator"]

        report = format_full_report(
            scan_metadata={},
            pod_security_findings=findings,
            operator_info=info,
        )
        assert "## Operator Access Map" in report
        assert "## Detailed Findings" in report
        assert "## Executive Summary" in report
