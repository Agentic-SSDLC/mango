"""Structured evidence collection for findings and tool calls."""

import time


class Evidence:
    """A single piece of evidence supporting a finding or investigation action."""

    def __init__(self, action, result, status="OBSERVED", finding_id=None, source=None, sensitive_data=None):
        self.timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.action = action
        self.result = result
        self.status = status
        self.finding_id = finding_id
        self.source = source or "mango"
        self.sensitive_data = sensitive_data

    def to_dict(self):
        d = {
            "timestamp": self.timestamp,
            "action": self.action,
            "result": self.result,
            "status": self.status,
            "finding_id": self.finding_id,
            "source": self.source,
        }
        return d

    def __str__(self):
        prefix = {"CONFIRMED": "CONFIRMED", "POTENTIAL": "POTENTIAL", "MITIGATED": "MITIGATED"}.get(
            self.status, "OBSERVED"
        )
        return f"[{self.timestamp}] [{prefix}] {self.action}: {self.result}"


class EvidenceCollector:
    """Collects structured evidence across tool calls in an engagement."""

    def __init__(self):
        self.items = []

    def record(self, action, result, status="OBSERVED", finding_id=None, source=None, sensitive_data=None):
        """Record a single evidence item."""
        ev = Evidence(action, result, status, finding_id, source, sensitive_data)
        self.items.append(ev)
        return ev

    def confirm(self, action, result, finding_id=None, source=None):
        """Record a CONFIRMED evidence item."""
        return self.record(action, result, "CONFIRMED", finding_id, source)

    def potential(self, action, result, finding_id=None, source=None):
        """Record a POTENTIAL evidence item."""
        return self.record(action, result, "POTENTIAL", finding_id, source)

    def mitigated(self, action, result, finding_id=None, source=None):
        """Record a MITIGATED evidence item (e.g., webhook blocked)."""
        return self.record(action, result, "MITIGATED", finding_id, source)

    def get_confirmed(self):
        """Return all CONFIRMED evidence items."""
        return [e for e in self.items if e.status == "CONFIRMED"]

    def get_by_finding(self, finding_id):
        """Return all evidence for a specific finding."""
        return [e for e in self.items if e.finding_id == finding_id]

    def get_credentials(self):
        """Return all evidence items with sensitive_data (for agentic exploitation, never for reports)."""
        return [e for e in self.items if e.sensitive_data]

    def to_list(self):
        """Export all evidence as list of dicts."""
        return [e.to_dict() for e in self.items]

    def summary(self):
        """Return counts by status."""
        counts = {}
        for e in self.items:
            counts[e.status] = counts.get(e.status, 0) + 1
        return counts

    def format_for_report(self):
        """Format evidence as markdown for inclusion in reports."""
        if not self.items:
            return ""

        lines = []
        lines.append("## Evidence Trail\n")
        counts = self.summary()
        parts = [f"**{count} {status}**" for status, count in sorted(counts.items())]
        lines.append(f"{' | '.join(parts)}\n")

        current_source = None
        for ev in self.items:
            if ev.source != current_source:
                current_source = ev.source
                lines.append(f"### {current_source}\n")

            status_icon = {
                "CONFIRMED": "🔴",
                "POTENTIAL": "🟡",
                "MITIGATED": "🟢",
                "OBSERVED": "⚪",
            }.get(ev.status, "⚪")

            lines.append(f"- {status_icon} `{ev.timestamp}` **{ev.action}**")
            lines.append(f"  - Result: {ev.result}")
            if ev.finding_id:
                lines.append(f"  - Finding: {ev.finding_id}")
            lines.append("")

        return "\n".join(lines)


# Global collector for the current scan session
_collector = None


def get_collector():
    """Get or create the global evidence collector for this session."""
    global _collector
    if _collector is None:
        _collector = EvidenceCollector()
    return _collector


def reset_collector():
    """Reset the global collector (for testing)."""
    global _collector
    _collector = EvidenceCollector()
    return _collector
