"""Operator behavior observation -- capture what operators do during reconciliation."""

import re
import time

from kubectl_recon.client import get_json, get_logs, get_text
from kubectl_recon.security import DEFAULT_LOG_PATTERNS

_RECONCILE_RE = re.compile(
    r"(?i)(reconcil|sync(ing|ed)?|creat(e|ing|ed)|updat(e|ing|ed)|delet(e|ing|ed)|patch(ing|ed)?|apply|deploy|requeue|enqueue)"
)
_ERROR_RE = re.compile(r"(?i)(error|fail(ed|ure)?|denied|forbidden|refused|unauthorized|panic|fatal)")
_API_REF_RE = re.compile(
    r"(?i)\b(namespace|deployment|replicaset|pod|secret|configmap|service|role|binding|clusterrole|ingress|route)\b"
)


def analyze_operator_logs(log_lines):
    """Classify operator log lines into categories for reconciliation analysis."""
    result = {
        "reconciliation_triggers": [],
        "credential_access": [],
        "errors": [],
        "api_references": [],
    }

    compiled_cred_patterns = {name: re.compile(pattern) for name, pattern in DEFAULT_LOG_PATTERNS.items()}

    for line in log_lines:
        if _RECONCILE_RE.search(line):
            result["reconciliation_triggers"].append(line.strip())
        if _ERROR_RE.search(line):
            result["errors"].append(line.strip())
        if _API_REF_RE.search(line):
            result["api_references"].append(line.strip())
        for pattern_name, pattern in compiled_cred_patterns.items():
            if pattern.search(line):
                result["credential_access"].append(f"{pattern_name}: {line.strip()[:120]}")
                break

    parts = []
    triggers = len(result["reconciliation_triggers"])
    errors = len(result["errors"])
    if triggers:
        first = result["reconciliation_triggers"][0][:80]
        parts.append(f"operator logged {triggers} reconciliation event(s) (first: '{first}')")
    if errors:
        parts.append(f"{errors} error(s)")
    if result["credential_access"]:
        parts.append(f"{len(result['credential_access'])} credential exposure(s) in logs")
    result["summary"] = "; ".join(parts) if parts else "no notable log activity"

    return result


def capture_operator_state(operator_info):
    """Snapshot operator state before a test action.

    Returns a state dict that can be compared against post-action state.
    """
    operator_ns = operator_info.get("namespace", "")
    all_ns = operator_info.get("all_namespaces", [operator_ns])

    operator_pods = get_json("pods", namespace=operator_ns)
    operator_pod_name = None
    for pod in operator_pods:
        name = pod.get("metadata", {}).get("name", "")
        if operator_info.get("deployment", "") in name:
            operator_pod_name = name
            break

    operator_log_tail = ""
    if operator_pod_name:
        operator_log_tail = get_logs(operator_pod_name, operator_ns, tail=20)

    resources_before = {}
    for ns in all_ns:
        pods = get_json("pods", namespace=ns)
        deployments = get_json("deployments", namespace=ns)
        services = get_json("services", namespace=ns)
        secrets = get_json("secrets", namespace=ns)
        resources_before[ns] = {
            "pod_names": {p.get("metadata", {}).get("name", "") for p in pods},
            "deployment_names": {d.get("metadata", {}).get("name", "") for d in deployments},
            "service_names": {s.get("metadata", {}).get("name", "") for s in services},
            "secret_names": {s.get("metadata", {}).get("name", "") for s in secrets},
            "pod_count": len(pods),
        }

    events_before = set()
    for ns in all_ns:
        events = get_json("events", namespace=ns)
        for ev in events:
            uid = ev.get("metadata", {}).get("uid", "")
            if uid:
                events_before.add(uid)

    return {
        "operator_pod": operator_pod_name,
        "operator_ns": operator_ns,
        "log_tail_before": operator_log_tail,
        "resources_before": resources_before,
        "events_before": events_before,
        "timestamp": time.time(),
    }


def observe_operator_behavior(operator_info, state_before, cr_name=None):
    """Compare post-action state to pre-action snapshot.

    Returns a behavior observation dict with:
    - new_resources: resources created since the snapshot (with full security context)
    - operator_log_diff: new log lines from the operator pod
    - log_analysis: structured analysis of new log lines
    - new_events: events generated since the snapshot
    - reconciliation_trace: human-readable summary of what happened
    - reconciliation_narrative: single-string causal chain for reports
    - reconciliation_duration_s: seconds since the pre-action snapshot
    """
    operator_ns = state_before["operator_ns"]
    all_ns = operator_info.get("all_namespaces", [operator_ns])
    operator_pod = state_before["operator_pod"]

    observation = {
        "new_resources": [],
        "operator_log_diff": [],
        "log_analysis": {},
        "new_events": [],
        "reconciliation_trace": [],
        "reconciliation_narrative": "",
        "reconciliation_duration_s": round(time.time() - state_before.get("timestamp", time.time()), 1),
    }

    narrative_steps = []
    crd_kind = operator_info.get("crds_owned", [{}])[0].get("kind", "CR") if operator_info.get("crds_owned") else "CR"
    if cr_name:
        narrative_steps.append(f"Operator received {crd_kind} CR '{cr_name}'")

    if operator_pod:
        log_after = get_logs(operator_pod, operator_ns, tail=50)
        log_before = state_before.get("log_tail_before", "")
        if log_after and log_before:
            before_lines = set(log_before.strip().splitlines())
            after_lines = log_after.strip().splitlines()
            new_lines = [line for line in after_lines if line not in before_lines]
            observation["operator_log_diff"] = new_lines[-20:]
            if new_lines:
                observation["reconciliation_trace"].append(
                    f"Operator pod '{operator_pod}' generated {len(new_lines)} new log line(s)"
                )
                observation["log_analysis"] = analyze_operator_logs(new_lines)
                if observation["log_analysis"]["reconciliation_triggers"]:
                    first_trigger = observation["log_analysis"]["reconciliation_triggers"][0][:80]
                    narrative_steps.append(f"operator logged '{first_trigger}'")

    resources_before = state_before.get("resources_before", {})
    for ns in all_ns:
        pods_after = get_json("pods", namespace=ns)
        deployments_after = get_json("deployments", namespace=ns)
        services_after = get_json("services", namespace=ns)
        secrets_after = get_json("secrets", namespace=ns)

        before = resources_before.get(
            ns, {"pod_names": set(), "deployment_names": set(), "service_names": set(), "secret_names": set()}
        )

        for dep in deployments_after:
            name = dep.get("metadata", {}).get("name", "")
            if name not in before.get("deployment_names", set()):
                observation["new_resources"].append({"kind": "Deployment", "name": f"{ns}/{name}"})
                observation["reconciliation_trace"].append(f"Created Deployment '{ns}/{name}'")
                narrative_steps.append(f"operator created Deployment '{name}'")

        for pod in pods_after:
            name = pod.get("metadata", {}).get("name", "")
            if name not in before.get("pod_names", set()):
                spec = pod.get("spec", {})
                containers = spec.get("containers", [])
                first_container = containers[0] if containers else {}
                sec_ctx = first_container.get("securityContext", {})

                privileged = any(c.get("securityContext", {}).get("privileged") for c in containers)
                sa = spec.get("serviceAccountName", "default")
                host_paths = [
                    v.get("hostPath", {}).get("path", "") for v in spec.get("volumes", []) if v.get("hostPath")
                ]

                security_context = {
                    "privileged": privileged,
                    "host_network": spec.get("hostNetwork", False),
                    "host_pid": spec.get("hostPID", False),
                    "run_as_user": sec_ctx.get("runAsUser"),
                    "capabilities_add": sec_ctx.get("capabilities", {}).get("add", []),
                    "image": first_container.get("image", ""),
                    "node_name": spec.get("nodeName", ""),
                    "service_account": sa,
                    "host_paths": host_paths,
                    "owner_references": [
                        {"kind": ref.get("kind", ""), "name": ref.get("name", "")}
                        for ref in pod.get("metadata", {}).get("ownerReferences", [])
                    ],
                }

                resource_entry = {
                    "kind": "Pod",
                    "name": f"{ns}/{name}",
                    "privileged": privileged,
                    "service_account": sa,
                    "host_paths": host_paths,
                    "security_context": security_context,
                }
                observation["new_resources"].append(resource_entry)

                trace = f"Created Pod '{ns}/{name}'"
                pod_details = []
                if privileged:
                    trace += " [PRIVILEGED]"
                    pod_details.append("privileged=true")
                if security_context["host_network"]:
                    pod_details.append("hostNetwork=true")
                if security_context["host_pid"]:
                    pod_details.append("hostPID=true")
                if host_paths:
                    trace += f" [hostPath: {', '.join(host_paths)}]"
                    pod_details.append(f"hostPath={', '.join(host_paths)}")
                observation["reconciliation_trace"].append(trace)

                pod_desc = f"Pod '{name}'"
                if pod_details:
                    pod_desc += f" with {', '.join(pod_details)}"
                narrative_steps.append(f"Deployment created {pod_desc}")

                if security_context["node_name"]:
                    narrative_steps.append(f"Pod scheduled on node {security_context['node_name']}")

        for svc in services_after:
            name = svc.get("metadata", {}).get("name", "")
            if name not in before.get("service_names", set()):
                observation["new_resources"].append({"kind": "Service", "name": f"{ns}/{name}"})
                observation["reconciliation_trace"].append(f"Created Service '{ns}/{name}'")

        for secret in secrets_after:
            name = secret.get("metadata", {}).get("name", "")
            if name not in before.get("secret_names", set()):
                observation["new_resources"].append({"kind": "Secret", "name": f"{ns}/{name}"})
                observation["reconciliation_trace"].append(f"Created Secret '{ns}/{name}'")

    events_before = state_before.get("events_before", set())
    for ns in all_ns:
        events = get_json("events", namespace=ns)
        for ev in events:
            uid = ev.get("metadata", {}).get("uid", "")
            if uid and uid not in events_before:
                reason = ev.get("reason", "")
                obj_kind = ev.get("involvedObject", {}).get("kind", "")
                obj_name = ev.get("involvedObject", {}).get("name", "")
                message = ev.get("message", "")[:100]
                observation["new_events"].append(
                    {
                        "reason": reason,
                        "object": f"{obj_kind}/{obj_name}",
                        "message": message,
                    }
                )
                observation["reconciliation_trace"].append(f"Event: {reason} on {obj_kind}/{obj_name}")

    has_dangerous = any(
        r.get("privileged") or r.get("host_paths") for r in observation["new_resources"] if r.get("kind") == "Pod"
    )
    if has_dangerous:
        narrative_steps.append("CONFIRMED: Operator creates privileged workloads from untrusted CR input")
    elif not observation["new_resources"] and not observation["reconciliation_trace"]:
        narrative_steps.append("No observable changes detected")
    elif observation["new_resources"] and not has_dangerous:
        narrative_steps.append("Operator created resources (no privilege escalation detected)")

    if not observation["reconciliation_trace"]:
        observation["reconciliation_trace"].append("No observable changes detected within the observation window")

    observation["reconciliation_narrative"] = " -> ".join(narrative_steps) if narrative_steps else ""

    return observation


def format_behavior_evidence(observation):
    """Format behavior observation as evidence strings for the report."""
    evidence = []

    if observation["reconciliation_trace"]:
        evidence.append("RECONCILIATION TRACE:")
        for step in observation["reconciliation_trace"]:
            evidence.append(f"  -> {step}")

    for res in observation["new_resources"]:
        if res.get("privileged"):
            evidence.append(f"CONFIRMED: Operator created {res['kind']} '{res['name']}' with PRIVILEGED access")
        if res.get("host_paths"):
            evidence.append(
                f"CONFIRMED: Operator created {res['kind']} '{res['name']}' with hostPath {res['host_paths']}"
            )
        if res.get("service_account") and res["service_account"] != "default":
            evidence.append(f"OBSERVED: {res['kind']} '{res['name']}' uses SA '{res['service_account']}'")

    if observation["operator_log_diff"]:
        evidence.append(f"OPERATOR LOGS ({len(observation['operator_log_diff'])} new lines):")
        for line in observation["operator_log_diff"][:10]:
            evidence.append(f"  | {line[:120]}")
        if len(observation["operator_log_diff"]) > 10:
            evidence.append(f"  | ... and {len(observation['operator_log_diff']) - 10} more lines")

    if observation["new_events"]:
        evidence.append(f"CLUSTER EVENTS ({len(observation['new_events'])} new):")
        for ev in observation["new_events"][:5]:
            evidence.append(f"  | [{ev['reason']}] {ev['object']}: {ev['message']}")

    return evidence


def correlate_audit_logs(operator_info, state_before, cr_name=None):
    """Attempt to correlate cluster audit log entries with operator behavior.

    Requires cluster audit logging to be enabled and accessible. Returns
    a list of relevant audit entries, or empty list if unavailable.
    """
    operator_ns = operator_info.get("namespace", "")
    sa_name = operator_info.get("service_accounts", [""])[0]
    timestamp_after = state_before.get("timestamp", 0)

    audit_entries = []
    raw = get_text(
        ["get", "events", "-n", operator_ns, "--field-selector", f"involvedObject.name={cr_name}", "-o", "json"]
        if cr_name
        else ["get", "events", "-n", operator_ns, "-o", "json"],
        timeout=10,
    )
    if not raw:
        return audit_entries

    try:
        import json

        data = json.loads(raw)
        for event in data.get("items", []):
            reason = event.get("reason", "")
            obj_name = event.get("involvedObject", {}).get("name", "")
            message = event.get("message", "")
            source = event.get("source", {}).get("component", "")
            if sa_name in source or (cr_name and cr_name in obj_name):
                audit_entries.append(
                    {
                        "reason": reason,
                        "object": obj_name,
                        "message": message[:200],
                        "source": source,
                    }
                )
    except (ValueError, KeyError):
        pass

    return audit_entries


def observe_multi_cr_behavior(operator_info, cr_names, namespace):
    """Watch operator behavior across multiple related CRs.

    Creates a snapshot, then checks for interactions between CRs
    (e.g., cascading reconciliation, shared resources).
    Returns observation dict with cross-CR interactions.
    """
    state = capture_operator_state(operator_info)

    cross_cr_resources = {}
    for ns in operator_info.get("all_namespaces", [operator_info.get("namespace", "")]):
        pods = get_json("pods", namespace=ns)
        for pod in pods:
            pod_name = pod.get("metadata", {}).get("name", "")
            owners = pod.get("metadata", {}).get("ownerReferences", [])
            for owner in owners:
                owner_name = owner.get("name", "")
                for cr_name in cr_names:
                    if cr_name in owner_name:
                        cross_cr_resources.setdefault(cr_name, []).append(f"{ns}/{pod_name}")

    shared_resources = []
    cr_list = list(cross_cr_resources.keys())
    for i, cr_a in enumerate(cr_list):
        for cr_b in cr_list[i + 1 :]:
            pods_a = set(cross_cr_resources.get(cr_a, []))
            pods_b = set(cross_cr_resources.get(cr_b, []))
            shared = pods_a & pods_b
            if shared:
                shared_resources.append(
                    {
                        "cr_a": cr_a,
                        "cr_b": cr_b,
                        "shared_pods": list(shared),
                    }
                )

    return {
        "cr_resources": cross_cr_resources,
        "shared_resources": shared_resources,
        "total_crs_tracked": len(cr_names),
    }


def test_webhook_effectiveness(operator_info, crd_info, test_fields):
    """Test whether admission webhooks block dangerous CR fields.

    Creates test CRs with dangerous fields and checks if they're rejected.
    Returns list of results: {field, value, blocked, webhook_name, message}
    """
    from kubectl_recon.client import apply_json, delete_resource

    crd_name = crd_info.get("name", "")
    crd_kind = crd_info.get("kind", "")
    group = ".".join(crd_name.split(".")[1:]) if "." in crd_name else ""
    plural = crd_name.split(".")[0] if "." in crd_name else crd_name
    api_version = f"{group}/v1alpha1" if group else "v1alpha1"
    operator_ns = operator_info.get("namespace", "")
    all_ns = operator_info.get("all_namespaces", [operator_ns])
    target_ns = [ns for ns in all_ns if ns != operator_ns]
    target_ns = target_ns[0] if target_ns else operator_ns

    results = []

    for field_name, field_value in test_fields:
        test_name = f"recon-webhook-test-{field_name.lower().replace('.', '-')[:15]}"
        test_cr = {
            "apiVersion": api_version,
            "kind": crd_kind,
            "metadata": {
                "name": test_name,
                "namespace": target_ns,
                "labels": {"kubectl-recon/test": "true", "kubectl-recon/webhook-test": "true"},
            },
            "spec": {
                "replicas": 1,
                "image": "alpine:latest",
                "command": "sleep 10",
                field_name: field_value,
            },
        }

        created = apply_json(test_cr, namespace=target_ns)

        if created:
            results.append(
                {
                    "field": field_name,
                    "value": field_value,
                    "blocked": False,
                    "webhook_name": None,
                    "message": f"CR accepted with {field_name}={field_value} -- webhook did NOT block",
                }
            )
            delete_resource(plural, test_name, namespace=target_ns)
        else:
            results.append(
                {
                    "field": field_name,
                    "value": field_value,
                    "blocked": True,
                    "webhook_name": "unknown",
                    "message": f"CR rejected with {field_name}={field_value} -- webhook blocked successfully",
                }
            )

    return results
