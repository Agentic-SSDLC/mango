"""Tests for structured evidence collection."""

from kubectl_recon.evidence import Evidence, EvidenceCollector, reset_collector


class TestEvidence:
    def test_create_evidence(self):
        ev = Evidence("oc auth can-i list secrets", "yes", status="CONFIRMED", finding_id="K8S-SEC-030")
        assert ev.action == "oc auth can-i list secrets"
        assert ev.result == "yes"
        assert ev.status == "CONFIRMED"
        assert ev.finding_id == "K8S-SEC-030"
        assert ev.timestamp

    def test_to_dict(self):
        ev = Evidence("test action", "test result", status="POTENTIAL")
        d = ev.to_dict()
        assert d["action"] == "test action"
        assert d["result"] == "test result"
        assert d["status"] == "POTENTIAL"
        assert "timestamp" in d
        assert "source" in d

    def test_str_format(self):
        ev = Evidence("test", "result", status="CONFIRMED")
        s = str(ev)
        assert "CONFIRMED" in s
        assert "test" in s
        assert "result" in s


class TestEvidenceCollector:
    def test_record(self):
        collector = EvidenceCollector()
        ev = collector.record("action", "result")
        assert len(collector.items) == 1
        assert ev.status == "OBSERVED"

    def test_confirm(self):
        collector = EvidenceCollector()
        ev = collector.confirm("check", "passed", finding_id="K8S-SEC-001")
        assert ev.status == "CONFIRMED"
        assert ev.finding_id == "K8S-SEC-001"

    def test_potential(self):
        collector = EvidenceCollector()
        ev = collector.potential("check", "uncertain")
        assert ev.status == "POTENTIAL"

    def test_mitigated(self):
        collector = EvidenceCollector()
        ev = collector.mitigated("webhook test", "CR rejected")
        assert ev.status == "MITIGATED"

    def test_get_confirmed(self):
        collector = EvidenceCollector()
        collector.confirm("a", "1")
        collector.potential("b", "2")
        collector.confirm("c", "3")
        assert len(collector.get_confirmed()) == 2

    def test_get_by_finding(self):
        collector = EvidenceCollector()
        collector.confirm("a", "1", finding_id="K8S-SEC-001")
        collector.confirm("b", "2", finding_id="K8S-SEC-002")
        collector.confirm("c", "3", finding_id="K8S-SEC-001")
        assert len(collector.get_by_finding("K8S-SEC-001")) == 2

    def test_to_list(self):
        collector = EvidenceCollector()
        collector.record("a", "1")
        collector.record("b", "2")
        result = collector.to_list()
        assert len(result) == 2
        assert all(isinstance(e, dict) for e in result)

    def test_summary(self):
        collector = EvidenceCollector()
        collector.confirm("a", "1")
        collector.confirm("b", "2")
        collector.potential("c", "3")
        collector.mitigated("d", "4")
        s = collector.summary()
        assert s["CONFIRMED"] == 2
        assert s["POTENTIAL"] == 1
        assert s["MITIGATED"] == 1

    def test_format_for_report(self):
        collector = EvidenceCollector()
        collector.confirm("oc auth can-i list secrets", "yes", finding_id="K8S-SEC-030", source="verify")
        collector.mitigated("Create test CR", "webhook rejected", source="prove_exploit")
        report = collector.format_for_report()
        assert "## Evidence Trail" in report
        assert "CONFIRMED" in report
        assert "MITIGATED" in report
        assert "verify" in report
        assert "prove_exploit" in report

    def test_empty_format(self):
        collector = EvidenceCollector()
        assert collector.format_for_report() == ""


class TestGlobalCollector:
    def test_reset(self):
        collector = reset_collector()
        assert len(collector.items) == 0
        collector.record("test", "result")
        assert len(collector.items) == 1
        collector2 = reset_collector()
        assert len(collector2.items) == 0
