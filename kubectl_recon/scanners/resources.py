"""Resource discovery and sanitization."""

import json
import subprocess
import sys

from kubectl_recon.constants import CLUSTER_RESOURCES, OC

IGNORED_RESOURCES = ["events", "endpoints", "endpointslices", "componentstatuses", "apiservices"]


def get_namespaced_resources(namespace=None, all_namespaces=False):
    """
    Discover and fetch namespaced API resources.
    Returns: (items_list, skipped_resources_dict)
    """
    scope_msg = "ALL namespaces" if all_namespaces else f"namespace '{namespace}'"
    print(f"🔍 Discovering namespaced API resources in {scope_msg}...", file=sys.stderr)
    try:
        cmd = [OC, "api-resources", "--verbs=list", "--namespaced", "-o", "name"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE).decode("utf-8")
        resource_types = [line.strip() for line in output.splitlines() if line.strip()]
        resource_types = [r for r in resource_types if r not in IGNORED_RESOURCES]
    except subprocess.CalledProcessError as e:
        error_msg = e.stderr.decode("utf-8") if e.stderr else str(e)
        print(f"❌ Error listing api-resources: {error_msg}", file=sys.stderr)
        sys.exit(1)

    joined_resources = ",".join(resource_types)
    print("📦 Fetching namespaced resource data...", file=sys.stderr)
    skipped = {}

    try:
        cmd = [OC, "get", joined_resources, "-o", "json", "--ignore-not-found"]
        if all_namespaces:
            cmd.append("--all-namespaces")
        else:
            cmd.extend(["-n", namespace])
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

        # Handle empty output
        if not output or not output.strip():
            return [], skipped

        # Parse JSON with error handling
        try:
            return json.loads(output).get("items", []), skipped
        except json.JSONDecodeError as json_err:
            print(f"⚠️  WARNING: Invalid JSON response from kubectl: {json_err}", file=sys.stderr)
            print(f"   Output was: {output[:200].decode('utf-8', errors='ignore')}...", file=sys.stderr)
            return [], skipped
    except subprocess.CalledProcessError as e:
        error_msg = e.stderr.decode("utf-8") if e.stderr else str(e)

        # Check if it's a permission error
        if "forbidden" in error_msg.lower() or "unauthorized" in error_msg.lower():
            print("⚠️  WARNING: Insufficient permissions for some namespaced resources.", file=sys.stderr)
            print("   Attempting to fetch resources individually...", file=sys.stderr)

            # Try fetching resources individually to get what we can
            all_items = []
            for resource_type in resource_types:
                try:
                    cmd = [OC, "get", resource_type, "-o", "json", "--ignore-not-found"]
                    if all_namespaces:
                        cmd.append("--all-namespaces")
                    else:
                        cmd.extend(["-n", namespace])
                    output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

                    # Handle empty or invalid output
                    if not output or not output.strip():
                        continue

                    try:
                        items = json.loads(output).get("items", [])
                        all_items.extend(items)
                    except json.JSONDecodeError:
                        skipped[resource_type] = "Invalid JSON response"
                        continue
                except subprocess.CalledProcessError as inner_e:
                    inner_error = inner_e.stderr.decode("utf-8") if inner_e.stderr else str(inner_e)
                    if "forbidden" in inner_error.lower() or "unauthorized" in inner_error.lower():
                        skipped[resource_type] = "Insufficient permissions"
                    else:
                        skipped[resource_type] = f"Error: {inner_error[:100]}"

            if skipped:
                print(
                    f"   ⚠️  Could not access {len(skipped)} resource type(s): {', '.join(list(skipped.keys())[:5])}",
                    file=sys.stderr,
                )

            return all_items, skipped
        else:
            print(f"❌ Error fetching resources: {error_msg}", file=sys.stderr)
            sys.exit(1)


def get_cluster_resources(related_namespace=None):
    """
    Fetches cluster-scoped resources with smart RBAC filtering.
    Returns: (items_list, skipped_resources_dict)
    """
    print("🌐 Attempting to fetch cluster-scoped security resources...", file=sys.stderr)
    joined_resources = ",".join(CLUSTER_RESOURCES)
    skipped = {}

    try:
        cmd = [OC, "get", joined_resources, "-o", "json", "--ignore-not-found"]
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)

        # Handle empty output
        if not output or not output.strip():
            return [], skipped

        # Parse JSON with error handling
        try:
            items = json.loads(output).get("items", [])
        except json.JSONDecodeError as json_err:
            print(f"⚠️  WARNING: Invalid JSON response from kubectl (cluster resources): {json_err}", file=sys.stderr)
            return [], skipped
    except subprocess.CalledProcessError as e:
        error_output = e.stderr.decode("utf-8") if e.stderr else str(e)

        # Check if it's a permission error
        if "forbidden" in error_output.lower() or "unauthorized" in error_output.lower():
            print("⚠️  WARNING: Insufficient permissions for cluster-scoped resources.", file=sys.stderr)
            print(f"   This audit will be incomplete. Missing: {', '.join(CLUSTER_RESOURCES)}", file=sys.stderr)
            print("   💡 TIP: Use --no-cluster-scope flag for namespace-only audits", file=sys.stderr)
            skipped = {res: "Insufficient permissions" for res in CLUSTER_RESOURCES}
        else:
            print(f"⚠️  WARNING: Failed to fetch cluster resources: {error_output}", file=sys.stderr)
            skipped = {res: f"Error: {error_output[:100]}" for res in CLUSTER_RESOURCES}

        return [], skipped

    if not related_namespace:
        return items, skipped

    print(f"🕵️  Filtering for cluster resources related to namespace '{related_namespace}'...", file=sys.stderr)
    filtered_items = []
    relevant_roles = set()
    for item in items:
        kind = item.get("kind")
        if kind == "ClusterRoleBinding":
            subjects = item.get("subjects", [])
            if any(s.get("namespace") == related_namespace for s in subjects):
                filtered_items.append(item)
                relevant_roles.add(item.get("roleRef", {}).get("name"))
        elif kind in ["Node", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"]:
            filtered_items.append(item)
    for item in items:
        if item.get("kind") == "ClusterRole" and item.get("metadata", {}).get("name") in relevant_roles:
            filtered_items.append(item)
    return filtered_items, skipped


def sanitize_data(items):
    """Clean up Kubernetes JSON to reduce tokens and redact secrets."""
    cleaned_items = []
    print(f"🧹 Sanitizing, redacting, and pruning {len(items)} resources...", file=sys.stderr)
    for item in items:
        kind = item.get("kind", "")
        metadata = item.get("metadata", {})

        # REDACT SECRETS
        if kind == "Secret":
            if "data" in item:
                item["data"] = {k: "<REDACTED>" for k in item["data"]}
            if "stringData" in item:
                item["stringData"] = {k: "<REDACTED>" for k in item["stringData"]}

        # Remove Noisy Metadata
        if "managedFields" in metadata:
            del metadata["managedFields"]
        if "annotations" in metadata:
            keys_to_remove = [k for k in metadata["annotations"] if "last-applied-configuration" in k]
            for k in keys_to_remove:
                del metadata["annotations"][k]

        # Prune Status
        if "status" in item and kind not in ["Pod", "Node"]:
            del item["status"]

        # Strip Node Status
        if kind == "Node" and "status" in item:
            keep_status = {}
            for field in ["capacity", "allocatable", "conditions", "addresses", "nodeInfo"]:
                if field in item["status"]:
                    keep_status[field] = item["status"][field]
            item["status"] = keep_status

        # Truncate ConfigMaps
        if kind == "ConfigMap" and "data" in item:
            for k, v in item["data"].items():
                if len(v) > 500:
                    item["data"][k] = v[:500] + "... <TRUNCATED>"

        cleaned_items.append(item)
    return cleaned_items
