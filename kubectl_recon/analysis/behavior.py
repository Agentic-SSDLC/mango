"""Operator behavior observation -- capture what operators do during reconciliation."""

import time

from kubectl_recon.client import get_json, get_logs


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


def observe_operator_behavior(operator_info, state_before):
    """Compare post-action state to pre-action snapshot.

    Returns a behavior observation dict with:
    - new_resources: resources created since the snapshot
    - operator_log_diff: new log lines from the operator pod
    - new_events: events generated since the snapshot
    - reconciliation_trace: human-readable summary of what happened
    """
    operator_ns = state_before["operator_ns"]
    all_ns = operator_info.get("all_namespaces", [operator_ns])
    operator_pod = state_before["operator_pod"]

    observation = {
        "new_resources": [],
        "operator_log_diff": [],
        "new_events": [],
        "reconciliation_trace": [],
    }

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

    resources_before = state_before.get("resources_before", {})
    for ns in all_ns:
        pods_after = get_json("pods", namespace=ns)
        deployments_after = get_json("deployments", namespace=ns)
        services_after = get_json("services", namespace=ns)
        secrets_after = get_json("secrets", namespace=ns)

        before = resources_before.get(
            ns, {"pod_names": set(), "deployment_names": set(), "service_names": set(), "secret_names": set()}
        )

        for pod in pods_after:
            name = pod.get("metadata", {}).get("name", "")
            if name not in before.get("pod_names", set()):
                spec = pod.get("spec", {})
                privileged = any(c.get("securityContext", {}).get("privileged") for c in spec.get("containers", []))
                sa = spec.get("serviceAccountName", "default")
                host_paths = [
                    v.get("hostPath", {}).get("path", "") for v in spec.get("volumes", []) if v.get("hostPath")
                ]
                resource_entry = {
                    "kind": "Pod",
                    "name": f"{ns}/{name}",
                    "privileged": privileged,
                    "service_account": sa,
                    "host_paths": host_paths,
                }
                observation["new_resources"].append(resource_entry)
                trace = f"Created Pod '{ns}/{name}'"
                if privileged:
                    trace += " [PRIVILEGED]"
                if host_paths:
                    trace += f" [hostPath: {', '.join(host_paths)}]"
                observation["reconciliation_trace"].append(trace)

        for dep in deployments_after:
            name = dep.get("metadata", {}).get("name", "")
            if name not in before.get("deployment_names", set()):
                observation["new_resources"].append({"kind": "Deployment", "name": f"{ns}/{name}"})
                observation["reconciliation_trace"].append(f"Created Deployment '{ns}/{name}'")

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

    if not observation["reconciliation_trace"]:
        observation["reconciliation_trace"].append("No observable changes detected within the observation window")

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
