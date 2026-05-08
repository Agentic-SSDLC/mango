"""Engagement state management -- save, load, and resume multi-session pentesting."""

import json
import os
import time

ENGAGEMENT_DIR = ".recon-engagement"


def _get_cluster_context():
    """Get current cluster context, returning empty dict if unavailable (e.g. offline)."""
    try:
        from kubectl_recon.client import get_cluster_context

        return get_cluster_context()
    except Exception:
        return {}


class EngagementState:
    """Persistent engagement state across scanning sessions."""

    def __init__(self, path=None):
        self.path = path or ENGAGEMENT_DIR
        self.sessions = []
        self.findings = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
        self.evidence = []
        self.hypotheses_tested = []
        self.hypotheses_pending = []
        self.attack_paths = []
        self.operator_profiles = []
        self.clusters = []
        self.metadata = {
            "created": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "last_updated": "",
            "target": "",
            "sessions_count": 0,
        }

    def _record_cluster(self, cluster_ctx):
        """Track a cluster if not already seen (by server URL)."""
        if not cluster_ctx or not cluster_ctx.get("server"):
            return
        existing_servers = {c.get("server", "") for c in self.clusters}
        if cluster_ctx["server"] not in existing_servers:
            self.clusters.append(
                {
                    "context": cluster_ctx.get("context", ""),
                    "server": cluster_ctx.get("server", ""),
                    "user": cluster_ctx.get("user", ""),
                    "first_seen": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )

    def start_session(self, target="", args_str="", cluster_context=None):
        """Record the start of a new scanning session."""
        if cluster_context is None:
            cluster_context = _get_cluster_context()

        session = {
            "id": len(self.sessions) + 1,
            "start": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "end": "",
            "target": target,
            "args": args_str,
            "cluster_context": cluster_context.get("context", ""),
            "cluster_server": cluster_context.get("server", ""),
            "findings_added": 0,
            "evidence_added": 0,
        }
        self.sessions.append(session)
        self.metadata["last_updated"] = session["start"]
        self.metadata["sessions_count"] = len(self.sessions)
        if target:
            self.metadata["target"] = target
        self._record_cluster(cluster_context)
        return session

    def end_session(self):
        """Record the end of the current session."""
        if self.sessions:
            self.sessions[-1]["end"] = time.strftime("%Y-%m-%dT%H:%M:%SZ")

    def add_findings(self, new_findings):
        """Merge new findings into the engagement, deduplicating."""
        added = 0
        for sev, items in new_findings.items():
            existing = set(self.findings.get(sev, []))
            for item in items:
                if item not in existing:
                    self.findings.setdefault(sev, []).append(item)
                    added += 1
        if self.sessions:
            self.sessions[-1]["findings_added"] = added
        return added

    def add_evidence(self, evidence_items):
        """Add evidence items from the current session."""
        added = 0
        for item in evidence_items:
            self.evidence.append(item)
            added += 1
        if self.sessions:
            self.sessions[-1]["evidence_added"] = added
        return added

    def record_hypothesis_tested(self, hypothesis_name, result):
        """Record that a hypothesis was tested and its outcome."""
        self.hypotheses_tested.append(
            {
                "name": hypothesis_name,
                "result": result,
                "session": len(self.sessions),
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )

    def set_pending_hypotheses(self, hypotheses):
        """Set the list of hypotheses still to be investigated."""
        self.hypotheses_pending = hypotheses

    def add_attack_paths(self, paths):
        """Merge new attack paths, deduplicating by title."""
        existing_titles = {p.get("title", "") for p in self.attack_paths}
        for path in paths:
            if path.get("title", "") not in existing_titles:
                self.attack_paths.append(path)

    def add_operator_profiles(self, profiles):
        """Merge operator profiles from multi-operator scanning."""
        existing_names = {p["name"] for p in self.operator_profiles}
        for profile in profiles:
            if profile["name"] not in existing_names:
                self.operator_profiles.append(profile)

    def save(self):
        """Save engagement state to disk."""
        os.makedirs(self.path, exist_ok=True)

        self.metadata["last_updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ")

        state = {
            "version": "1.1",
            "metadata": self.metadata,
            "clusters": self.clusters,
            "sessions": self.sessions,
            "findings": self.findings,
            "evidence": self.evidence,
            "hypotheses_tested": self.hypotheses_tested,
            "hypotheses_pending": self.hypotheses_pending,
            "attack_paths": self.attack_paths,
            "operator_profiles": [
                {k: v for k, v in p.items() if k != "dangerous_permissions"} for p in self.operator_profiles
            ],
        }

        state_file = os.path.join(self.path, "state.json")
        with open(state_file, "w") as f:
            json.dump(state, f, indent=2, default=str)

        if self.evidence:
            evidence_file = os.path.join(self.path, "evidence.json")
            with open(evidence_file, "w") as f:
                json.dump(self.evidence, f, indent=2, default=str)

        return state_file

    @classmethod
    def load(cls, path=None):
        """Load engagement state from disk. Returns None if not found."""
        path = path or ENGAGEMENT_DIR
        state_file = os.path.join(path, "state.json")

        if not os.path.exists(state_file):
            return None

        with open(state_file) as f:
            data = json.load(f)

        engagement = cls(path=path)
        engagement.metadata = data.get("metadata", engagement.metadata)
        engagement.clusters = data.get("clusters", [])
        engagement.sessions = data.get("sessions", [])
        engagement.findings = data.get("findings", engagement.findings)
        engagement.evidence = data.get("evidence", [])
        engagement.hypotheses_tested = data.get("hypotheses_tested", [])
        engagement.hypotheses_pending = data.get("hypotheses_pending", [])
        engagement.attack_paths = data.get("attack_paths", [])
        engagement.operator_profiles = data.get("operator_profiles", [])

        return engagement

    def summary(self):
        """Return a summary of the engagement state."""
        total_findings = sum(len(v) for v in self.findings.values())
        confirmed = sum(1 for e in self.evidence if e.get("status") == "CONFIRMED")
        return {
            "sessions": len(self.sessions),
            "clusters": len(self.clusters),
            "total_findings": total_findings,
            "evidence_items": len(self.evidence),
            "confirmed": confirmed,
            "hypotheses_tested": len(self.hypotheses_tested),
            "hypotheses_pending": len(self.hypotheses_pending),
            "attack_paths": len(self.attack_paths),
            "operator_profiles": len(self.operator_profiles),
            "target": self.metadata.get("target", ""),
            "created": self.metadata.get("created", ""),
            "last_updated": self.metadata.get("last_updated", ""),
        }

    def format_investigation_trail(self):
        """Format the engagement history as markdown for reports."""
        lines = []
        lines.append("## Investigation Trail\n")

        s = self.summary()
        lines.append(
            f"**{s['sessions']} session(s)** | **{s['total_findings']} findings** | "
            f"**{s['confirmed']} confirmed** | **{s['hypotheses_tested']} hypotheses tested**\n"
        )

        if self.clusters and len(self.clusters) > 1:
            lines.append("### Clusters\n")
            lines.append("| Context | Server | First Seen |")
            lines.append("|---------|--------|------------|")
            for c in self.clusters:
                lines.append(f"| {c.get('context', '')} | {c.get('server', '')} | {c.get('first_seen', '')} |")
            lines.append("")

        if self.sessions:
            lines.append("### Sessions\n")
            multi_cluster = len(self.clusters) > 1
            if multi_cluster:
                lines.append("| # | Start | End | Target | Cluster | Findings | Evidence |")
                lines.append("|---|-------|-----|--------|---------|----------|----------|")
            else:
                lines.append("| # | Start | End | Target | Findings | Evidence |")
                lines.append("|---|-------|-----|--------|----------|----------|")
            for session in self.sessions:
                cluster_col = f" {session.get('cluster_context', '')} |" if multi_cluster else ""
                lines.append(
                    f"| {session['id']} | {session['start']} | {session.get('end', 'ongoing')} "
                    f"| {session.get('target', '')} |{cluster_col} +{session.get('findings_added', 0)} "
                    f"| +{session.get('evidence_added', 0)} |"
                )
            lines.append("")

        if self.hypotheses_tested:
            lines.append("### Hypotheses Investigated\n")
            for h in self.hypotheses_tested:
                lines.append(f"- **{h['name']}** (session {h['session']}): {h['result']}")
            lines.append("")

        if self.hypotheses_pending:
            lines.append("### Remaining Hypotheses\n")
            for h in self.hypotheses_pending:
                name = h.get("name", h) if isinstance(h, dict) else str(h)
                lines.append(f"- {name}")
            lines.append("")

        return "\n".join(lines)
