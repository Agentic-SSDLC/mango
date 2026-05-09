"""Tests for engagement state management."""

import json
import os

from kubectl_recon.engagement import EngagementState


class TestEngagementState:
    def test_create_engagement(self):
        eng = EngagementState(path="/tmp/test-engagement")
        assert eng.metadata["sessions_count"] == 0
        assert len(eng.sessions) == 0

    def test_start_session(self):
        eng = EngagementState(path="/tmp/test-engagement")
        session = eng.start_session(target="vuln-operator", args_str="--operator vuln-operator", cluster_context={})
        assert session["id"] == 1
        assert session["target"] == "vuln-operator"
        assert eng.metadata["sessions_count"] == 1

    def test_end_session(self):
        eng = EngagementState(path="/tmp/test-engagement")
        eng.start_session(target="test", cluster_context={})
        eng.end_session()
        assert eng.sessions[0]["end"] != ""

    def test_add_findings_dedup(self):
        eng = EngagementState(path="/tmp/test-engagement")
        eng.start_session(cluster_context={})
        eng.add_findings({"CRITICAL": ["finding 1", "finding 2"], "IMPORTANT": []})
        eng.add_findings({"CRITICAL": ["finding 1", "finding 3"], "IMPORTANT": ["finding 4"]})
        assert len(eng.findings["CRITICAL"]) == 3
        assert len(eng.findings["IMPORTANT"]) == 1

    def test_add_evidence(self):
        eng = EngagementState(path="/tmp/test-engagement")
        eng.start_session(cluster_context={})
        eng.add_evidence(
            [
                {"action": "test", "result": "pass", "status": "CONFIRMED"},
                {"action": "test2", "result": "fail", "status": "POTENTIAL"},
            ]
        )
        assert len(eng.evidence) == 2

    def test_record_hypothesis(self):
        eng = EngagementState(path="/tmp/test-engagement")
        eng.start_session(cluster_context={})
        eng.record_hypothesis_tested("Container Escape", "CONFIRMED: privileged + hostPath")
        assert len(eng.hypotheses_tested) == 1
        assert eng.hypotheses_tested[0]["name"] == "Container Escape"

    def test_save_and_load(self, tmp_path):
        eng = EngagementState(path=str(tmp_path / "engagement"))
        eng.start_session(target="vuln-operator", cluster_context={})
        eng.add_findings({"CRITICAL": ["finding 1"], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []})
        eng.add_evidence([{"action": "test", "status": "CONFIRMED"}])
        eng.record_hypothesis_tested("Test Hypothesis", "CONFIRMED")
        eng.end_session()
        state_file = eng.save()

        assert os.path.exists(state_file)

        loaded = EngagementState.load(str(tmp_path / "engagement"))
        assert loaded is not None
        assert len(loaded.sessions) == 1
        assert len(loaded.findings["CRITICAL"]) == 1
        assert len(loaded.evidence) == 1
        assert len(loaded.hypotheses_tested) == 1

    def test_load_nonexistent(self):
        loaded = EngagementState.load("/tmp/nonexistent-engagement-dir")
        assert loaded is None

    def test_multi_session(self, tmp_path):
        eng = EngagementState(path=str(tmp_path / "engagement"))
        eng.start_session(target="session1", cluster_context={})
        eng.add_findings({"CRITICAL": ["finding 1"], "IMPORTANT": []})
        eng.end_session()
        eng.save()

        eng2 = EngagementState.load(str(tmp_path / "engagement"))
        eng2.start_session(target="session2", cluster_context={})
        eng2.add_findings({"CRITICAL": ["finding 2"], "IMPORTANT": ["finding 3"]})
        eng2.end_session()
        eng2.save()

        eng3 = EngagementState.load(str(tmp_path / "engagement"))
        assert len(eng3.sessions) == 2
        assert len(eng3.findings["CRITICAL"]) == 2
        assert eng3.summary()["sessions"] == 2

    def test_summary(self):
        eng = EngagementState(path="/tmp/test-engagement")
        eng.start_session(target="test", cluster_context={})
        eng.add_findings({"CRITICAL": ["f1"], "IMPORTANT": ["f2", "f3"]})
        eng.add_evidence([{"status": "CONFIRMED"}, {"status": "POTENTIAL"}])

        s = eng.summary()
        assert s["total_findings"] == 3
        assert s["evidence_items"] == 2
        assert s["confirmed"] == 1
        assert s["sessions"] == 1

    def test_format_investigation_trail(self):
        eng = EngagementState(path="/tmp/test-engagement")
        eng.start_session(target="vuln-operator", cluster_context={})
        eng.add_findings({"CRITICAL": ["finding"]})
        eng.record_hypothesis_tested("Container Escape", "CONFIRMED")
        eng.set_pending_hypotheses([{"name": "Config Injection"}])
        eng.end_session()

        trail = eng.format_investigation_trail()
        assert "## Investigation Trail" in trail
        assert "Container Escape" in trail
        assert "Config Injection" in trail
        assert "1 session" in trail

    def test_add_attack_paths_dedup(self):
        eng = EngagementState(path="/tmp/test-engagement")
        eng.add_attack_paths([{"title": "Path A"}, {"title": "Path B"}])
        eng.add_attack_paths([{"title": "Path A"}, {"title": "Path C"}])
        assert len(eng.attack_paths) == 3

    def test_add_operator_profiles_dedup(self):
        eng = EngagementState(path="/tmp/test-engagement")
        eng.add_operator_profiles([{"name": "op-a"}, {"name": "op-b"}])
        eng.add_operator_profiles([{"name": "op-a"}, {"name": "op-c"}])
        assert len(eng.operator_profiles) == 3

    def test_cluster_context_tracked(self):
        eng = EngagementState(path="/tmp/test-engagement")
        ctx = {"context": "dev-cluster", "server": "https://api.dev.example.com:6443", "user": "admin"}
        session = eng.start_session(target="test", cluster_context=ctx)
        assert session["cluster_context"] == "dev-cluster"
        assert session["cluster_server"] == "https://api.dev.example.com:6443"
        assert len(eng.clusters) == 1
        assert eng.clusters[0]["server"] == "https://api.dev.example.com:6443"

    def test_multi_cluster_dedup(self):
        eng = EngagementState(path="/tmp/test-engagement")
        ctx1 = {"context": "dev", "server": "https://dev.example.com:6443", "user": "admin"}
        ctx2 = {"context": "staging", "server": "https://staging.example.com:6443", "user": "admin"}
        eng.start_session(target="op-dev", cluster_context=ctx1)
        eng.end_session()
        eng.start_session(target="op-staging", cluster_context=ctx2)
        eng.end_session()
        eng.start_session(target="op-dev-2", cluster_context=ctx1)
        assert len(eng.clusters) == 2
        assert eng.summary()["clusters"] == 2

    def test_multi_cluster_investigation_trail(self):
        eng = EngagementState(path="/tmp/test-engagement")
        ctx1 = {"context": "dev", "server": "https://dev.example.com:6443", "user": "admin"}
        ctx2 = {"context": "staging", "server": "https://staging.example.com:6443", "user": "admin"}
        eng.start_session(target="op1", cluster_context=ctx1)
        eng.end_session()
        eng.start_session(target="op2", cluster_context=ctx2)
        eng.end_session()
        trail = eng.format_investigation_trail()
        assert "### Clusters" in trail
        assert "dev.example.com" in trail
        assert "staging.example.com" in trail

    def test_cluster_context_persisted(self, tmp_path):
        eng = EngagementState(path=str(tmp_path / "engagement"))
        ctx = {"context": "prod", "server": "https://prod.example.com:6443", "user": "admin"}
        eng.start_session(target="test", cluster_context=ctx)
        eng.end_session()
        eng.save()

        loaded = EngagementState.load(str(tmp_path / "engagement"))
        assert len(loaded.clusters) == 1
        assert loaded.clusters[0]["server"] == "https://prod.example.com:6443"
        assert loaded.sessions[0]["cluster_context"] == "prod"

    def test_empty_cluster_context(self):
        eng = EngagementState(path="/tmp/test-engagement")
        eng.start_session(target="test", cluster_context={})
        assert len(eng.clusters) == 0
        assert eng.sessions[0]["cluster_context"] == ""
