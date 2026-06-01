#!/usr/bin/env python3

import argparse
import concurrent.futures
import json
import subprocess
import sys
from datetime import datetime

from mango.analysis.attack_paths import build_attack_paths
from mango.analysis.enhance import check_fail_on_policy, enhance_offline_findings
from mango.analysis.verify import verify_findings
from mango.config import get_api_key, load_config
from mango.constants import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_MODEL,
    OC,
    VERSION,
)
from mango.gemini import query_gemini
from mango.output.json_output import convert_to_json, write_json_output
from mango.output.markdown import format_full_report as format_markdown_report
from mango.output.metadata import collect_scan_metadata, format_metadata_header
from mango.output.sarif import convert_to_sarif, write_sarif_output
from mango.scanners.active import run_active_recon
from mango.scanners.dns_interception import scan_dns_interception
from mango.scanners.events import get_event_summary
from mango.scanners.external_connections import scan_external_connections
from mango.scanners.logs import scan_logs
from mango.scanners.network import scan_network_policies, scan_psa_labels, scan_scc_usage
from mango.scanners.operator import (
    assess_blast_radius,
    detect_rbac_drift,
    discover_operand_namespaces,
    discover_operator,
    discover_operator_crds,
    discover_operator_webhooks,
    format_operator_report,
    generate_operator_findings,
    get_csv_data,
    map_operator_rbac,
)
from mango.scanners.pods import scan_pod_security
from mango.scanners.rbac import (
    scan_admission_enforcement,
    scan_advanced_permissions,
    scan_cluster_security,
    scan_configmap_content,
    scan_finalizers_and_leases,
    scan_oauth_config,
    scan_rbac,
    scan_token_lifetime,
)
from mango.scanners.recon import format_recon_report, gather_recon_data
from mango.scanners.resources import get_cluster_resources, get_namespaced_resources, sanitize_data
from mango.scanners.service_mesh import scan_service_mesh
from mango.security import DEFAULT_LOG_PATTERNS

SEVERITY_RANK = {"LOW": 0, "MODERATE": 1, "IMPORTANT": 2, "CRITICAL": 3}


def _should_show_severity(sev, min_severity):
    """Check if a severity level meets the minimum threshold for display."""
    if not min_severity:
        return True
    return SEVERITY_RANK.get(sev, -1) >= SEVERITY_RANK.get(min_severity, 0)


def _namespace_info(args):
    """Build namespace scope description string."""
    if hasattr(args, "operator") and args.operator:
        return f"Operator: {args.operator}"
    if args.all_namespaces:
        return "All namespaces (cluster-wide)"
    return f"Namespace: {args.namespace}"


def _parse_args():
    """Parse command-line arguments and return the args namespace."""
    parser = argparse.ArgumentParser(
        description="Perform a security audit on a OpenShift/K8s namespace. Works with namespace-level or cluster-admin permissions.",
        epilog="""
Workflow shortcuts:
  %(prog)s --operator NAME --quick              # Fast attack surface recon
  %(prog)s --operator NAME --full -o report     # Full passive assessment
  %(prog)s --operator NAME --exploit            # Prove exploitation + persistence
  %(prog)s --operator NAME --auto-engage        # Full autonomous pentest
  %(prog)s --operator NAME --comprehensive      # EVERYTHING — max coverage

Common workflows:
  %(prog)s -n production -o report --format all                    # Scan namespace
  %(prog)s --operator my-operator --offline-only -o report --format all  # Scan operator
  %(prog)s -A --offline-only -o cluster --format all               # Scan entire cluster
  %(prog)s --scan-all-operators -o multi-op --format all           # All operators + cross-operator chains

Exploitation & verification:
  %(prog)s --operator NAME --prove-exploit                         # CRD exploitation (dry-run)
  %(prog)s --operator NAME --prove-exploit --no-dry-run            # Live exploit demo
  %(prog)s --operator NAME --test-persistence                      # Persistence mechanisms
  %(prog)s -n production --verify --attack-paths                   # Verify + chain findings

Multi-session & remediation:
  %(prog)s --operator NAME --save-engagement --resume              # Multi-session engagement
  %(prog)s -n production --baseline previous.json                  # Compare against prior scan

CI/CD:
  %(prog)s -n staging --fail-on CRITICAL --format sarif -o scan.sarif  # Pipeline gate
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-n", "--namespace", help="The namespace to audit.", default="default")
    parser.add_argument(
        "-A",
        "--all-namespaces",
        action="store_true",
        help="Audit resources in all namespaces (requires cluster-admin).",
    )
    parser.add_argument(
        "--no-cluster-scope",
        action="store_true",
        help="Skip cluster-scoped resources (use when you only have namespace-level permissions).",
    )
    parser.add_argument(
        "--operator",
        help="Scan by operator name (deployment name). Discovers all namespaces the operator touches "
        "via RBAC, CRDs, and operands. Runs scans across all discovered namespaces. "
        "Includes access mapping, RBAC drift detection, and supply chain assessment.",
    )
    parser.add_argument(
        "--list-operators",
        action="store_true",
        help="List available operator deployments in the cluster and exit.",
    )
    parser.add_argument(
        "--scan-all-operators",
        action="store_true",
        help="Scan every operator in the cluster, map combined RBAC, and find cross-operator attack chains.",
    )
    parser.add_argument(
        "--checks",
        help="Comma-separated list of checks to run: pods,logs,network,psa,scc,events,recon,rbac. Default: all.",
    )
    parser.add_argument(
        "--skip",
        help="Comma-separated list of checks to skip: pods,logs,network,psa,scc,events,recon,rbac.",
    )
    parser.add_argument(
        "--active-recon",
        action="store_true",
        help="Deploy an ephemeral pod into the cluster to run active checks (port scanning, TLS validation, metadata probing). Requires explicit opt-in.",
    )
    parser.add_argument(
        "--recon-image",
        default="alpine/curl:latest",
        help="Container image for active recon pod (default: alpine/curl:latest).",
    )
    parser.add_argument(
        "--recon-timeout", type=int, default=120, help="Timeout in seconds for active recon pod (default: 120)."
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Show what active recon would do without deploying a pod."
    )
    parser.add_argument(
        "--port-scan",
        choices=["top1000", "full", "none"],
        default="top1000",
        dest="port_scan_scope",
        help="Port scan scope for active recon: top1000 (default), full (all 65535, slow), none (skip).",
    )
    parser.add_argument(
        "--prove-exploit",
        action="store_true",
        help="Safely demonstrate operator exploitation by creating test CRs. Requires --operator. Dry-run by default unless --no-dry-run is set.",
    )
    parser.add_argument(
        "--no-dry-run",
        action="store_true",
        help="Run exploit demonstrations live (creates and cleans up test resources). Use with --prove-exploit.",
    )
    parser.add_argument(
        "--test-persistence",
        action="store_true",
        help="Test whether compromised operator SAs can establish persistent access (RBAC backdoors, webhook injection, subscription tampering, hostPath persistence).",
    )
    parser.add_argument(
        "--external-surface",
        action="store_true",
        help="Gather cluster-wide external attack surface intelligence (Routes, NodePorts, LBs, API server, console, OAuth). "
        "Automatically included with -A. Outputs tool-ready formats (hostnames, nmap, Burp URLs).",
    )
    parser.add_argument(
        "--tenant-isolation",
        action="store_true",
        help="Run passive multi-tenancy isolation checks: SA isolation matrix, webhook scope, resource quotas, node scheduling, network isolation.",
    )
    parser.add_argument(
        "--tenant-test",
        action="store_true",
        help="Deploy a simulated attacker tenant pod in a separate namespace to test isolation. "
        "Use --tenant-ns to specify an existing namespace as the attacker.",
    )
    parser.add_argument(
        "--tenant-ns",
        metavar="NAME",
        help="Use an existing namespace as the attacker tenant (with --tenant-test).",
    )
    parser.add_argument(
        "--tenant-namespaces",
        metavar="NS1,NS2,...",
        help="Explicit list of tenant namespaces to test (with --tenant-isolation).",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Quick recon mode: fast attack surface enumeration with testing guidance. Equivalent to --checks recon --offline-only --target-brief.",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Full assessment: verify, attack-paths, active-recon, target-brief, all formats.",
    )
    parser.add_argument(
        "--exploit",
        action="store_true",
        help="Exploitation testing: prove-exploit and test-persistence. Requires --operator.",
    )
    parser.add_argument(
        "--auto-engage",
        action="store_true",
        help="Full autonomous pentest workflow: scan, verify, attack-paths, active-recon, prove-exploit, test-persistence, target-brief, report. Requires --operator.",
    )
    parser.add_argument(
        "--comprehensive",
        action="store_true",
        help="Maximum coverage: everything in --auto-engage plus tenant-test (simulated attacker) "
        "and online CVE enrichment. The single command for maximum coverage. "
        "Add -A --external-surface separately for cluster-wide external surface. Requires --operator.",
    )
    parser.add_argument(
        "--online-enrich",
        action="store_true",
        help="Query OSV.dev for additional kernel CVEs beyond the built-in database. "
        "Requires network access. Default: offline-only using built-in CVE database.",
    )
    parser.add_argument(
        "--baseline",
        metavar="PREVIOUS.json",
        help="Compare current scan against a previous JSON scan result. Shows fixed, new, and unchanged findings.",
    )
    parser.add_argument(
        "--note",
        metavar="TEXT",
        help="Add a note to the engagement (requires --save-engagement). Use for pre-engagement context, scope clarifications, or accepted risk documentation.",
    )
    parser.add_argument(
        "--save-engagement",
        action="store_true",
        help="Save scan results, evidence, and investigation state to .mango-engagement/ for multi-session pentesting.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume a previous engagement from .mango-engagement/. Merges new findings with prior sessions.",
    )
    parser.add_argument(
        "--engagement-dir",
        default=".mango-engagement",
        help="Directory for engagement state (default: .mango-engagement).",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify findings using safe runtime probes (oc auth can-i, pod spec checks). Tags each finding as CONFIRMED, POTENTIAL, or FALSE_POSITIVE.",
    )
    parser.add_argument(
        "--attack-paths",
        action="store_true",
        help="Correlate findings into attack paths showing exploitation sequences with risk scores.",
    )
    parser.add_argument("--log-patterns", help="Path to a file containing custom regex patterns for log scanning.")
    parser.add_argument(
        "--log-tail", type=int, default=50, help="Number of lines to scan from the end of each log (default: 50)."
    )
    parser.add_argument(
        "--offline-only",
        action="store_true",
        help="Run offline scans only (no Gemini API calls). In Claude Code, Claude provides the AI analysis via MCP tools.",
    )
    parser.add_argument(
        "--target-brief",
        action="store_true",
        dest="target_brief",
        help="Add a target brief section to the report with attack surface mapping, ready-to-run testing commands, and engagement guidance.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enhanced offline reporting with detailed explanations and remediation guidance.",
    )
    parser.add_argument(
        "--full-output",
        action="store_true",
        help="Show complete output without truncation (can be very large). Default: truncates long lists for readability.",
    )
    parser.add_argument(
        "--format",
        choices=["markdown", "json", "sarif", "all"],
        default="markdown",
        dest="output_format",
        help="Output format. 'all' with -o produces .md, .json, and .sarif files. "
        "json/sarif go to stdout if -o is not set. Default: markdown.",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=0,
        help="Split AI analysis into chunks of N resources for large clusters. Default: 0 (disabled).",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=3,
        help="Number of concurrent AI batch requests. Default: 3.",
    )
    parser.add_argument(
        "--parallel-workers",
        type=int,
        default=10,
        help="Number of parallel workers for pod/log scanning (default: 10). Higher values speed up large cluster scans.",
    )
    parser.add_argument(
        "--max-pods",
        type=int,
        default=0,
        help="Maximum pods to scan (0=unlimited). Useful for sampling large clusters. Random sampling used if exceeded.",
    )
    parser.add_argument(
        "--namespace-batch",
        action="store_true",
        help="Process namespaces one at a time for -A scans. Auto-enabled for large clusters.",
    )
    parser.add_argument("-o", "--output", help="Save the report to a specific file path.")
    parser.add_argument("--model", help="Gemini model to use (only for standalone CLI, not needed in Claude Code).")
    parser.add_argument(
        "--config", help=f"Path to configuration file (default: {DEFAULT_CONFIG_PATH})", default=DEFAULT_CONFIG_PATH
    )
    parser.add_argument(
        "--min-severity",
        choices=["CRITICAL", "IMPORTANT", "MODERATE", "LOW"],
        help="Only show findings at or above this severity in console output. Does not affect file output.",
    )
    parser.add_argument(
        "--fail-on",
        choices=["CRITICAL", "IMPORTANT", "MODERATE", "LOW"],
        help="Exit with code 2 if findings exist at or above this severity. Use in CI/CD pipelines to gate deployments.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")

    return parser.parse_args()


def _run_list_operators(args):
    """List available operator deployments and exit."""
    try:
        cmd = [OC, "get", "deployments", "-o", "json"]
        if args.namespace and args.namespace != "default":
            cmd.extend(["-n", args.namespace])
        else:
            cmd.append("-A")
        output = subprocess.check_output(cmd, stderr=subprocess.PIPE)
        deployments = json.loads(output).get("items", [])
        operators = []
        for dep in deployments:
            name = dep.get("metadata", {}).get("name", "")
            ns = dep.get("metadata", {}).get("namespace", "")
            if "operator" in name.lower():
                sa = dep.get("spec", {}).get("template", {}).get("spec", {}).get("serviceAccountName", "default")
                operators.append((ns, name, sa))
        scope = f"in namespace '{args.namespace}'" if args.namespace and args.namespace != "default" else "cluster-wide"
        if operators:
            print(f"Available operator deployments {scope} ({len(operators)}):\n")
            print(f"  {'NAMESPACE':<45} {'DEPLOYMENT':<45} {'SERVICE ACCOUNT'}")
            print(f"  {'-' * 44} {'-' * 44} {'-' * 30}")
            for ns, name, sa in sorted(operators):
                print(f"  {ns:<45} {name:<45} {sa}")
            print("\nUse: oc mango --operator <DEPLOYMENT> [--offline-only]")
        else:
            print(f"No operator deployments found {scope}.", file=sys.stderr)
    except Exception as e:
        print(f"❌ Error listing deployments: {e}", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)


def _run_operator_scan(args, api_key, config, scan_metadata):
    """Discover operator scope, run scans across all discovered namespaces, and generate report."""
    print(f"\n🔍 Discovering operator: {args.operator}", file=sys.stderr)

    csv_data = get_csv_data(args.operator, args.namespace)
    try:
        operator_info = discover_operator(args.operator)
    except RuntimeError as e:
        print(f"❌ {e}", file=sys.stderr)
        sys.exit(1)

    rbac = map_operator_rbac(operator_info["service_accounts"], operator_info["namespace"])
    operator_info["rbac"] = rbac

    operator_info["crds_owned"] = discover_operator_crds(args.operator, operator_info["namespace"], csv_data)
    operator_info["webhooks"] = discover_operator_webhooks(args.operator, operator_info["namespace"], csv_data)
    operator_info["operand_namespaces"] = discover_operand_namespaces(
        operator_info["crds_owned"], operator_info["namespace"]
    )

    if csv_data:
        operator_info["rbac_drift"] = detect_rbac_drift(csv_data, rbac)
        operator_info["csv_name"] = csv_data.get("metadata", {}).get("name")
        operator_info["operator_version"] = csv_data.get("spec", {}).get("version", "")
        sub = csv_data.get("_subscription", {}).get("spec", {})
        operator_info["supply_chain"] = {
            "image": operator_info.get("image", "unknown"),
            "catalog_source": sub.get("source", ""),
            "channel": sub.get("channel", ""),
            "install_plan_approval": sub.get("installPlanApproval", ""),
        }
    else:
        operator_info["rbac_drift"] = []
        operator_info["operator_version"] = ""
        operator_info["supply_chain"] = {"image": operator_info.get("image", "unknown")}

    operator_info["blast_radius"] = assess_blast_radius(
        rbac, operator_info["crds_owned"], operator_info["webhooks"], operator_info["operand_namespaces"]
    )

    from mango.scanners.operator import build_operator_profile
    from mango.scanners.operator_exploit import extract_crd_descriptions

    crd_descs = []
    for crd in operator_info["crds_owned"]:
        crd_descs.extend(extract_crd_descriptions(crd["name"]))
    operator_info["operator_profile"] = build_operator_profile(operator_info, csv_data, crd_descs)

    all_ns = set()
    all_ns.add(operator_info["namespace"])
    all_ns.update(operator_info["operand_namespaces"])
    for rb in rbac.get("role_bindings", []):
        all_ns.add(rb["namespace"])
    operator_info["all_namespaces"] = sorted(all_ns)

    print(format_operator_report(operator_info, full_output=args.full_output))

    scan_metadata["scope"] = f"operator: {args.operator}"
    scan_metadata["operator_namespaces"] = operator_info["all_namespaces"]

    print(
        f"📋 Scanning {len(operator_info['all_namespaces'])} namespaces: {', '.join(operator_info['all_namespaces'])}",
        file=sys.stderr,
    )

    all_pod_findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    all_log_summary_parts = []
    audit_warnings = []

    for ns in operator_info["all_namespaces"]:
        print(f"\n📍 Scanning namespace: {ns}", file=sys.stderr)

        if "pods" in args._enabled_checks:
            _, pod_findings, pod_warning = scan_pod_security(
                namespace=ns, full_output=args.full_output, max_pods=args.max_pods
            )
            if pod_warning:
                audit_warnings.append(f"{ns}: {pod_warning}")
            for sev in all_pod_findings:
                all_pod_findings[sev].extend(pod_findings.get(sev, []))

        extras = []
        if "network" in args._enabled_checks:
            extras.append(scan_network_policies(namespace=ns)[1])
        if "psa" in args._enabled_checks:
            extras.append(scan_psa_labels(namespace=ns)[1])
        if "scc" in args._enabled_checks:
            extras.append(scan_scc_usage(namespace=ns)[1])
        if "rbac" in args._enabled_checks:
            extras.append(scan_rbac(namespace=ns)[1])
            extras.append(scan_configmap_content(namespace=ns)[1])
            extras.append(scan_finalizers_and_leases(namespace=ns)[1])
            extras.append(scan_advanced_permissions(namespace=ns)[1])
            extras.append(scan_cluster_security(namespace=ns)[1])
            extras.append(scan_admission_enforcement(namespace=ns)[1])
            extras.append(scan_oauth_config()[1])
            extras.append(scan_token_lifetime(namespace=ns)[1])

            from mango.scanners.control_plane import scan_control_plane, scan_managed_service_attacks

            extras.append(scan_control_plane(namespace=ns)[1])
            extras.append(scan_managed_service_attacks(namespace=ns)[1])
        if "network" in args._enabled_checks:
            extras.append(scan_dns_interception(namespace=ns, operator_info=operator_info)[1])
            extras.append(scan_external_connections(namespace=ns, operator_info=operator_info)[1])
            extras.append(scan_service_mesh(namespace=ns)[1])
        for extra in extras:
            for sev in all_pod_findings:
                all_pod_findings[sev].extend(extra.get(sev, []))

    external_surface_data = None
    if getattr(args, "external_surface", False):
        from mango.scanners.external_surface import scan_external_surface

        external_surface_data = scan_external_surface(
            namespace=operator_info["namespace"],
            cluster_wide=True,
        )

    for ns in operator_info["all_namespaces"]:
        if "logs" in args._enabled_checks:
            log_summary_ns, _, log_warning = scan_logs(
                namespace=ns, log_tail=args.log_tail, parallel_workers=args.parallel_workers, max_pods=args.max_pods
            )
            if log_warning:
                audit_warnings.append(f"{ns}: {log_warning}")
            if log_summary_ns:
                all_log_summary_parts.append(log_summary_ns)

    if "active" in args._enabled_checks:
        if args.dry_run:
            run_active_recon(
                operator_info["namespace"],
                args.recon_image,
                args.recon_timeout,
                dry_run=True,
                cross_ns_targets=operator_info["all_namespaces"],
                port_scan_scope=args.port_scan_scope,
            )
            sys.exit(0)
        _, active_findings, _ = run_active_recon(
            operator_info["namespace"],
            args.recon_image,
            args.recon_timeout,
            cross_ns_targets=operator_info["all_namespaces"],
            operator_info=operator_info,
            port_scan_scope=args.port_scan_scope,
            online_enrich=getattr(args, "online_enrich", False),
        )
        for sev in all_pod_findings:
            all_pod_findings[sev].extend(active_findings.get(sev, []))

    if "tenant" in args._enabled_checks:
        from mango.scanners.tenant import run_simulated_attacker_tenant, scan_tenant_isolation

        if getattr(args, "tenant_isolation", False):
            _, tenant_findings, _ = scan_tenant_isolation(
                namespace=operator_info["namespace"],
                tenant_namespaces=getattr(args, "tenant_namespaces", None),
                all_namespaces=args.all_namespaces,
            )
            for sev in all_pod_findings:
                all_pod_findings[sev].extend(tenant_findings.get(sev, []))
        if getattr(args, "tenant_test", False):
            _, tenant_test_findings, _ = run_simulated_attacker_tenant(
                target_ns=operator_info["namespace"],
                tenant_ns=getattr(args, "tenant_ns", None),
                image=args.recon_image,
                timeout=args.recon_timeout,
                dry_run=args.dry_run,
            )
            for sev in all_pod_findings:
                all_pod_findings[sev].extend(tenant_test_findings.get(sev, []))

    operator_findings = generate_operator_findings(operator_info)
    for sev in all_pod_findings:
        all_pod_findings[sev].extend(operator_findings.get(sev, []))

    log_summary = "\n".join(all_log_summary_parts)
    event_summary, _ = get_event_summary(all_namespaces=True)
    namespace_info = _namespace_info(args)

    total = sum(len(v) for v in all_pod_findings.values())
    print(f"\n{'=' * 70}", file=sys.stderr)
    print(
        f"OPERATOR SCAN COMPLETE: {total} findings across {len(operator_info['all_namespaces'])} namespaces",
        file=sys.stderr,
    )
    print(f"{'=' * 70}", file=sys.stderr)

    from mango.output.metadata import add_scan_stats

    add_scan_stats(scan_metadata, all_pod_findings, operator_info.get("all_namespaces"))

    if args.sarif:
        sarif_output = convert_to_sarif(all_pod_findings, log_summary, namespace_info, scan_metadata)
        write_sarif_output(sarif_output, args.sarif_output)

    if args.json_output:
        write_json_output(args, all_pod_findings, log_summary, namespace_info, scan_metadata)

    # Build target brief if requested
    target_brief_text = ""
    combined_recon = None
    if args.target_brief:
        combined_recon = {
            "exposed_services": [],
            "ingresses_routes": [],
            "service_accounts": [],
            "secrets": [],
            "pods": [],
            "technologies": set(),
            "attack_surface": [],
            "network_policies": [],
        }
        for ns in operator_info["all_namespaces"]:
            ns_recon = gather_recon_data(namespace=ns)
            for key in [
                "exposed_services",
                "ingresses_routes",
                "service_accounts",
                "secrets",
                "pods",
                "attack_surface",
                "network_policies",
            ]:
                combined_recon[key].extend(ns_recon.get(key, []))
            combined_recon["technologies"].update(ns_recon.get("technologies", set()))
        target_brief_text = format_recon_report(
            combined_recon, namespace_info, include_guidance=True, full_output=args.full_output
        )

    verified = None
    if hasattr(args, "verify") and args.verify:
        json_data = convert_to_json(all_pod_findings, log_summary or "", namespace_info)
        if json_data.get("findings"):
            verified = verify_findings(json_data["findings"])
            confirmed = sum(1 for f in verified if f.get("verification_status") == "CONFIRMED")
            print(f"   ✅ {confirmed} CONFIRMED, ⚠️  {len(verified) - confirmed} POTENTIAL", file=sys.stderr)

    paths = None
    if hasattr(args, "attack_paths") and args.attack_paths:
        json_data = json_data if verified else convert_to_json(all_pod_findings, log_summary or "", namespace_info)
        if json_data.get("findings"):
            paths = build_attack_paths(json_data["findings"])
            if paths:
                print(f"   🎯 {len(paths)} attack path(s) identified", file=sys.stderr)

    # Exploit demonstration if requested
    exploit_results = None
    if hasattr(args, "prove_exploit") and args.prove_exploit:
        from mango.scanners.exploit_demo import run_exploit_demonstrations

        dry_run = not getattr(args, "no_dry_run", False)
        exploit_results = run_exploit_demonstrations(operator_info, dry_run=dry_run)
        confirmed_exploits = sum(1 for r in exploit_results if r["success"])
        if confirmed_exploits:
            print(f"   🔴 {confirmed_exploits} exploit(s) CONFIRMED", file=sys.stderr)
        webhook_bypasses = sum(
            1 for r in exploit_results for wr in r.get("webhook_results", []) if not wr.get("blocked")
        )
        if webhook_bypasses:
            print(f"   ⚠️  {webhook_bypasses} webhook bypass(es) -- fields not blocked", file=sys.stderr)

    # Persistence mechanism testing if requested
    persistence_results = None
    if hasattr(args, "test_persistence") and args.test_persistence and operator_info:
        from mango.scanners.persistence import test_persistence_mechanisms

        persistence_results = test_persistence_mechanisms(operator_info, dry_run=not getattr(args, "no_dry_run", False))
        for sev in all_pod_findings:
            all_pod_findings[sev].extend(persistence_results.get("findings", {}).get(sev, []))

    # Baseline comparison if requested
    remediation_results = None
    if hasattr(args, "baseline") and args.baseline:
        from mango.analysis.remediation import compare_with_baseline

        current_json = convert_to_json(all_pod_findings, log_summary or "", namespace_info)
        remediation_results = compare_with_baseline(current_json.get("findings", []), args.baseline)
        s = remediation_results["summary"]
        print(
            f"📊 Baseline comparison: {s['fixed_count']} fixed, {s['new_count']} new, {s['unchanged_count']} unchanged",
            file=sys.stderr,
        )

    # Generate hypotheses for the report
    hypotheses = None
    if any(all_pod_findings.values()):
        from mango.analysis.hypotheses import generate_hypotheses

        json_data_for_hyp = (
            json_data if (verified or paths) else convert_to_json(all_pod_findings, log_summary or "", namespace_info)
        )
        hypotheses = generate_hypotheses(
            json_data_for_hyp.get("findings", []),
            operator_info=operator_info,
            attack_paths=paths,
        )

    # AI-enhanced report if API key is available
    if api_key and not args.offline_only:
        print("\n🤖 Sending operator scan results to AI for enhanced analysis...", file=sys.stderr)
        all_resources = []
        for ns in operator_info["all_namespaces"]:
            ns_items, _ = get_namespaced_resources(namespace=ns)
            all_resources.extend(ns_items)
        if not args.no_cluster_scope:
            cluster_items, _ = get_cluster_resources(related_namespace=operator_info["namespace"])
            all_resources.extend(cluster_items)
        cleaned_data = sanitize_data(all_resources)

        model = args.model or config.get("model") or DEFAULT_MODEL
        checked_patterns_list = list(DEFAULT_LOG_PATTERNS.keys()) if log_summary else []
        pod_security_summary_text = ""
        for sev in ["CRITICAL", "IMPORTANT", "MODERATE", "LOW", "INFO"]:
            if all_pod_findings[sev]:
                pod_security_summary_text += f"\n### {sev} ({len(all_pod_findings[sev])} issues)\n"
                for finding in all_pod_findings[sev]:
                    pod_security_summary_text += f"{finding}\n"

        # Build exploit evidence and hypotheses text for Gemini
        exploit_evidence_text = None
        if exploit_results:
            exploit_lines = []
            for r in exploit_results:
                exploit_lines.append(f"Test: {r.get('crd_kind', '?')}/{r['field_tested']}={r['field_value']}")
                exploit_lines.append(
                    f"  Status: {'CONFIRMED' if r['success'] else 'DRY RUN' if any('DRY RUN' in e for e in r.get('evidence', [])) else 'UNCONFIRMED'}"
                )
                exploit_lines.append(f"  Chain: {r.get('chain', 'N/A')}")
                for e in r.get("evidence", []):
                    exploit_lines.append(f"  Evidence: {e}")
                exploit_lines.append("")
            exploit_evidence_text = "\n".join(exploit_lines)

        hypotheses_text = None
        if hypotheses:
            from mango.analysis.hypotheses import format_hypotheses_for_agent

            hypotheses_text = format_hypotheses_for_agent(hypotheses)

        full_report = query_gemini(
            api_key,
            model,
            cleaned_data,
            event_summary,
            log_summary or "",
            checked_patterns_list,
            pod_security_summary_text,
            {},
            exploit_evidence=exploit_evidence_text,
            hypotheses_text=hypotheses_text,
        )

        structured_report = format_markdown_report(
            scan_metadata=scan_metadata,
            pod_security_findings=all_pod_findings,
            log_summary=log_summary or "",
            operator_info=operator_info,
            target_brief_recon=combined_recon if target_brief_text else None,
            namespace_info=namespace_info,
            full_output=args.full_output,
            verified_findings=verified,
            attack_paths=paths,
            exploit_results=exploit_results,
            hypotheses=hypotheses,
            persistence_results=persistence_results,
            remediation_results=remediation_results,
            external_surface=external_surface_data,
        )

        if args.output:
            try:
                with open(args.output, "w") as f:
                    f.write(structured_report)
                    f.write("\n\n---\n\n## AI Analysis\n\n")
                    f.write(full_report)
                print(f"✅ Report saved to: {args.output}")
            except OSError as e:
                print(f"❌ Error saving report: {e}", file=sys.stderr)
        else:
            print(format_operator_report(operator_info, full_output=args.full_output))
            print(full_report)
    else:
        # Offline report
        if args.output:
            try:
                report = format_markdown_report(
                    scan_metadata=scan_metadata,
                    pod_security_findings=all_pod_findings,
                    log_summary=log_summary or "",
                    operator_info=operator_info,
                    target_brief_recon=combined_recon if target_brief_text else None,
                    namespace_info=namespace_info,
                    full_output=args.full_output,
                    verified_findings=verified,
                    attack_paths=paths,
                    exploit_results=exploit_results,
                    hypotheses=hypotheses,
                    persistence_results=persistence_results,
                    remediation_results=remediation_results,
                    external_surface=external_surface_data,
                )
                with open(args.output, "w") as f:
                    f.write(report)
                print(f"✅ Report saved to: {args.output}")
            except OSError as e:
                print(f"❌ Error saving report: {e}", file=sys.stderr)
        else:
            print(format_operator_report(operator_info, full_output=args.full_output))
            min_sev = getattr(args, "min_severity", None)
            for sev in ["CRITICAL", "IMPORTANT", "MODERATE", "LOW", "INFO"]:
                if all_pod_findings[sev] and _should_show_severity(sev, min_sev):
                    print(f"\n### {sev} ({len(all_pod_findings[sev])} issues)\n")
                    for finding in all_pod_findings[sev]:
                        print(finding)
            if log_summary:
                print(f"\n---\n\n{log_summary}")
            if target_brief_text:
                print(f"\n---\n\n{target_brief_text}")

    if args.fail_on:
        should_fail, fail_msg = check_fail_on_policy(args.fail_on, all_pod_findings, log_summary)
        if should_fail:
            print(f"\n{fail_msg}", file=sys.stderr)
            sys.exit(2)

    # Save engagement state if requested
    if hasattr(args, "_engagement") and args._engagement:
        from mango.evidence import get_collector

        eng = args._engagement
        eng.add_findings(all_pod_findings)
        new_evidence = get_collector().to_list()
        eng.track_evidence_transitions(new_evidence)
        eng.add_evidence(new_evidence)
        if paths:
            eng.add_attack_paths(paths)
        if hypotheses:
            eng.set_pending_hypotheses(hypotheses)
        eng.end_session()
        state_file = eng.save()
        print(f"📂 Engagement state saved to: {state_file}", file=sys.stderr)

    sys.exit(0)


def _run_offline_scan(
    args,
    scan_metadata,
    pod_security_findings,
    pod_security_summary,
    log_summary,
    checked_patterns,
    event_summary,
    audit_warnings,
    external_surface=None,
    verified_findings=None,
    attack_paths=None,
):
    """Run offline-only scan output: SARIF/JSON/console report and exit."""
    # Generate SARIF output if requested
    ns_info = _namespace_info(args)

    if args.sarif:
        sarif_output = convert_to_sarif(pod_security_findings, log_summary, ns_info, scan_metadata)
        write_sarif_output(sarif_output, args.sarif_output)

        if not args.output and not args.json_output and args.sarif_output:
            if args.fail_on:
                should_fail, fail_msg = check_fail_on_policy(args.fail_on, pod_security_findings, log_summary)
                if should_fail:
                    print(f"\n{fail_msg}", file=sys.stderr)
                    sys.exit(2)
            sys.exit(0)

    if args.json_output:
        write_json_output(args, pod_security_findings, log_summary, ns_info, scan_metadata)

        if not args.output:
            if args.fail_on:
                should_fail, fail_msg = check_fail_on_policy(args.fail_on, pod_security_findings, log_summary)
                if should_fail:
                    print(f"\n{fail_msg}", file=sys.stderr)
                    sys.exit(2)
            sys.exit(0)

    # Normal offline output (suppressed when --format json/sarif without -o)
    if not args._suppress_console:
        print("\n" + "=" * 70)
        print("OFFLINE SECURITY SCAN RESULTS")
        print("=" * 70 + "\n")

        results_found = False
        recon_data = None

        if args.scan_pods and pod_security_summary:
            print(pod_security_summary)

            # Add enhanced explanations if verbose mode
            if args.verbose and pod_security_findings:
                enhanced = enhance_offline_findings(pod_security_findings, verbose=True)
                print(enhanced)

            print("\n" + "-" * 70 + "\n")
            results_found = True

        if args.scan_logs and log_summary:
            print(log_summary)
            print("\n" + "-" * 70 + "\n")
            results_found = True

        # Also show events in offline mode
        if event_summary and "Unable to fetch" not in event_summary:
            print(event_summary)
            print("\n" + "-" * 70 + "\n")
            results_found = True

        if not results_found:
            print("ℹ️  No security issues detected in offline scans.\n")

        if audit_warnings:
            print(f"⚠️  {len(audit_warnings)} warning(s):")
            for warning in audit_warnings:
                print(f"   {warning}")
            print()

    # Build target brief if requested
    target_brief_text = ""
    recon_data = None
    if args.target_brief:
        ns_arg = args.namespace if not args.all_namespaces else None
        recon_data = gather_recon_data(namespace=ns_arg, all_namespaces=args.all_namespaces)
        target_brief_text = format_recon_report(
            recon_data, ns_info, include_guidance=True, full_output=args.full_output
        )

        if not args._suppress_console:
            print(target_brief_text)
            print("\n" + "-" * 70 + "\n")

    # Generate hypotheses for the report
    hypotheses = None
    if pod_security_findings and any(pod_security_findings.values()):
        from mango.analysis.hypotheses import generate_hypotheses

        json_data = convert_to_json(pod_security_findings, log_summary or "", ns_info)
        hypotheses = generate_hypotheses(json_data.get("findings", []))

    # Save to file if requested
    if args.output:
        try:
            report = format_markdown_report(
                scan_metadata=scan_metadata,
                pod_security_findings=pod_security_findings if args.scan_pods else {},
                log_summary=log_summary if args.scan_logs else "",
                event_summary=event_summary if event_summary and "Unable to fetch" not in event_summary else "",
                target_brief_recon=recon_data if args.target_brief else None,
                namespace_info=ns_info,
                checked_patterns=checked_patterns if args.scan_logs else None,
                full_output=args.full_output,
                hypotheses=hypotheses,
                external_surface=external_surface,
                verified_findings=verified_findings,
                attack_paths=attack_paths,
            )
            with open(args.output, "w") as f:
                f.write(report)
            print(f"✅ Scan results saved to: {args.output}")
        except OSError as e:
            print(f"❌ Error saving file: {e}", file=sys.stderr)

    if not args._suppress_console:
        print("=" * 70)
        print("ℹ️  Offline-only mode: no AI API calls were made.")
        print("   Run without --offline-only to enable AI-powered security analysis.")
        if args.verbose:
            print("   ✅ Verbose mode enabled: Enhanced explanations included.")
        print("=" * 70)

    if args.fail_on:
        should_fail, fail_msg = check_fail_on_policy(args.fail_on, pod_security_findings, log_summary)
        if should_fail:
            print(f"\n{fail_msg}", file=sys.stderr)
            sys.exit(2)
    sys.exit(0)


def _run_ai_scan(
    args,
    api_key,
    config,
    scan_metadata,
    pod_security_findings,
    pod_security_summary,
    log_summary,
    event_summary,
    checked_patterns,
):
    """Gather resources, query Gemini AI, and generate the AI-enhanced report."""
    # Track skipped resources
    all_skipped = {}
    audit_warnings = []

    model = args.model or config.get("model") or DEFAULT_MODEL

    # Gather Resources
    all_resources = []
    ns_items, ns_skipped = get_namespaced_resources(
        namespace=args.namespace if not args.all_namespaces else None, all_namespaces=args.all_namespaces
    )
    all_resources.extend(ns_items)
    all_skipped.update(ns_skipped)

    if not args.no_cluster_scope:
        target_ns = args.namespace if not args.all_namespaces else None
        cluster_items, cluster_skipped = get_cluster_resources(related_namespace=target_ns)
        all_resources.extend(cluster_items)
        all_skipped.update(cluster_skipped)
    else:
        print("ℹ️  Skipping cluster-scoped resources (--no-cluster-scope flag set)", file=sys.stderr)

    # Sanitize
    cleaned_data = sanitize_data(all_resources)

    if not cleaned_data and "No active 'Warning'" in event_summary and not log_summary:
        print("No resources found. Aborting.", file=sys.stderr)
        sys.exit(0)

    # Query AI (Batching Logic)
    # Default batch size for full cluster if not specified
    batch_size = args.batch_size
    if args.all_namespaces and batch_size == 0:
        batch_size = 50  # Safe default for -A
        print(f"ℹ️  Full cluster scan detected. Auto-enabling batch mode (Size: {batch_size}).", file=sys.stderr)

    full_report = ""

    if batch_size > 0 and len(cleaned_data) > batch_size:
        # BATCH MODE
        total_batches = (len(cleaned_data) + batch_size - 1) // batch_size
        print(
            f"📦 Processing {len(cleaned_data)} resources in {total_batches} batches with {args.concurrency} concurrent workers...",
            file=sys.stderr,
        )

        # Create Batches
        batches = []
        for i in range(0, len(cleaned_data), batch_size):
            current_batch_num = (i // batch_size) + 1
            batch_items = cleaned_data[i : i + batch_size]
            batches.append((current_batch_num, batch_items))

        # Execute Concurrently
        results = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as executor:
            future_to_batch = {
                executor.submit(
                    query_gemini,
                    api_key,
                    model,
                    b_items,
                    event_summary,
                    log_summary,
                    checked_patterns,
                    pod_security_summary,
                    all_skipped,
                    True,
                    b_idx,
                    total_batches,
                ): b_idx
                for b_idx, b_items in batches
            }

            print("🚀 Launched batches. Waiting for results...", file=sys.stderr)

            for future in concurrent.futures.as_completed(future_to_batch):
                b_idx = future_to_batch[future]
                try:
                    response = future.result()
                    results[b_idx] = response
                    print(f"✅ Batch {b_idx}/{total_batches} completed.", file=sys.stderr)
                except Exception as exc:
                    print(f"❌ Batch {b_idx} failed: {exc}", file=sys.stderr)
                    results[b_idx] = f"Error in Batch {b_idx}: {exc}"

        # Assemble report in order
        for i in range(1, total_batches + 1):
            full_report += f"\n\n# 📦 BATCH {i} REPORT\n\n" + results.get(i, "No data returned.")

    else:
        # SINGLE MODE
        full_report = query_gemini(
            api_key,
            model,
            cleaned_data,
            event_summary,
            log_summary,
            checked_patterns,
            pod_security_summary,
            all_skipped,
        )
    # Note: non-operator AI mode doesn't have exploit_results or hypotheses yet
    # since those require --operator. Future: add hypothesis generation for namespace scans.

    # Print summary of audit completeness
    print("\n" + "=" * 70, file=sys.stderr)
    print("AUDIT SUMMARY", file=sys.stderr)
    print("=" * 70, file=sys.stderr)

    if all_skipped:
        print(
            f"⚠️  WARNING: Audit is INCOMPLETE - {len(all_skipped)} resource type(s) could not be accessed",
            file=sys.stderr,
        )
        print("   This may be due to insufficient RBAC permissions.", file=sys.stderr)

        if args.full_output:
            # Show all skipped resources
            print(f"   Skipped resources: {', '.join(all_skipped.keys())}", file=sys.stderr)
        else:
            # Show first 10
            print(f"   Skipped resources: {', '.join(list(all_skipped.keys())[:10])}", file=sys.stderr)
            if len(all_skipped) > 10:
                print(f"   ... and {len(all_skipped) - 10} more (use --full-output to see all)", file=sys.stderr)
    else:
        print("✅ Audit appears complete - all requested resources were accessible", file=sys.stderr)

    if audit_warnings:
        print(f"\n⚠️  {len(audit_warnings)} warning(s) during audit:", file=sys.stderr)
        for warning in audit_warnings:
            print(f"   {warning}", file=sys.stderr)

    print("=" * 70 + "\n", file=sys.stderr)

    # Generate SARIF output if requested (AI mode)
    ns_info = _namespace_info(args)

    if args.sarif:
        sarif_output = convert_to_sarif(pod_security_findings, log_summary, ns_info, scan_metadata)
        write_sarif_output(sarif_output, args.sarif_output)

    if args.json_output:
        write_json_output(args, pod_security_findings, log_summary, ns_info, scan_metadata)

    if args.output:
        try:
            scan_metadata["scan_end"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
            with open(args.output, "w") as f:
                f.write(format_metadata_header(scan_metadata) + "\n")
                # Add completeness notice to the report itself
                if all_skipped:
                    if args.full_output:
                        skipped_resources_text = ", ".join(all_skipped.keys())
                    else:
                        skipped_resources_text = ", ".join(list(all_skipped.keys())[:20])
                        if len(all_skipped) > 20:
                            skipped_resources_text += (
                                f"\n... and {len(all_skipped) - 20} more (use --full-output to see all)"
                            )

                    completeness_notice = f"""# ⚠️  INCOMPLETE AUDIT NOTICE

This security audit could not access {len(all_skipped)} resource type(s) due to insufficient permissions.
The findings below represent a PARTIAL view of the security posture.

Inaccessible resources: {skipped_resources_text}

---

"""
                    f.write(completeness_notice)

                f.write(full_report)
            print(f"✅ Report saved to: {args.output}")
        except OSError as e:
            print(f"❌ Error saving file: {e}", file=sys.stderr)
            print(full_report)
    else:
        print("--- Gemini Security Audit & Recon Report ---\n")

        # Add completeness notice inline
        if all_skipped:
            print(f"⚠️  INCOMPLETE AUDIT: {len(all_skipped)} resource type(s) inaccessible\n")

        print(full_report)

    if args.fail_on:
        should_fail, fail_msg = check_fail_on_policy(args.fail_on, pod_security_findings, log_summary)
        if should_fail:
            print(f"\n{fail_msg}", file=sys.stderr)
            sys.exit(2)


def scan_namespace_batched(args, api_key, model, scan_metadata=None):
    """
    Optimized full cluster scanning that processes one namespace at a time.
    This dramatically improves performance and reduces memory usage for large clusters.

    Args:
        args: Parsed command-line arguments
        api_key: Gemini API key (None for offline mode)
        model: Gemini model name

    Returns: None (outputs directly)
    """
    print("\n🚀 NAMESPACE-BATCHED SCAN MODE (Optimized for Large Clusters)", file=sys.stderr)
    print("=" * 70, file=sys.stderr)

    # Get list of namespaces
    try:
        ns_cmd = [OC, "get", "namespaces", "-o", "json"]
        ns_output = subprocess.check_output(ns_cmd, stderr=subprocess.PIPE)
        namespaces_list = json.loads(ns_output).get("items", [])
        namespace_names = [ns.get("metadata", {}).get("name") for ns in namespaces_list]
        namespace_names = [ns for ns in namespace_names if ns]  # Filter out None values
    except Exception as e:
        print(f"❌ Error listing namespaces: {e}", file=sys.stderr)
        sys.exit(1)

    total_namespaces = len(namespace_names)
    print(f"📋 Found {total_namespaces} namespaces to scan", file=sys.stderr)
    print(
        f"⚙️  Settings: max_pods={args.max_pods or 'unlimited'}, parallel_workers={args.parallel_workers}",
        file=sys.stderr,
    )
    print("=" * 70, file=sys.stderr)

    # Track aggregate results
    all_pod_findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    all_log_findings = []
    all_warnings = []
    total_pods_scanned = 0
    total_issues_found = 0

    # Process each namespace
    for idx, ns in enumerate(namespace_names, 1):
        print(f"\n📍 [{idx}/{total_namespaces}] Processing namespace: {ns}", file=sys.stderr)
        print("-" * 70, file=sys.stderr)

        # Get pods for this namespace (fetch once, reuse for both scans)
        try:
            pod_cmd = [OC, "get", "pods", "-n", ns, "-o", "json"]
            pod_output = subprocess.check_output(pod_cmd, stderr=subprocess.PIPE)
            pods = json.loads(pod_output).get("items", [])
        except Exception as e:
            print(f"  ⚠️  Error fetching pods in {ns}: {e}", file=sys.stderr)
            continue

        if not pods:
            print(f"  ℹ️  No pods found in {ns}, skipping...", file=sys.stderr)
            continue

        print(f"  Found {len(pods)} pods in {ns}", file=sys.stderr)

        # Pod security scan
        if args.scan_pods:
            pod_summary, pod_findings, pod_warning = scan_pod_security(
                namespace=ns,
                all_namespaces=False,
                full_output=args.full_output,
                max_pods=args.max_pods,
                pods_cache=pods,  # Reuse fetched pod list
            )
            if pod_warning:
                all_warnings.append(f"{ns}: {pod_warning}")

            for severity in all_pod_findings:
                all_pod_findings[severity].extend(pod_findings.get(severity, []))

            extras = []
            if "network" in args._enabled_checks:
                extras.append(scan_network_policies(namespace=ns)[1])
            if "psa" in args._enabled_checks:
                extras.append(scan_psa_labels(namespace=ns)[1])
            if "scc" in args._enabled_checks:
                extras.append(scan_scc_usage(namespace=ns, pods_cache=pods)[1])
            if "rbac" in args._enabled_checks:
                extras.append(scan_rbac(namespace=ns)[1])
                extras.append(scan_configmap_content(namespace=ns)[1])
                extras.append(scan_finalizers_and_leases(namespace=ns)[1])
                extras.append(scan_advanced_permissions(namespace=ns)[1])
                extras.append(scan_cluster_security(namespace=ns)[1])
                extras.append(scan_admission_enforcement(namespace=ns)[1])
                extras.append(scan_token_lifetime(namespace=ns)[1])

                from mango.scanners.control_plane import scan_control_plane, scan_managed_service_attacks

                extras.append(scan_control_plane(namespace=ns)[1])
                extras.append(scan_managed_service_attacks(namespace=ns)[1])
            if "network" in args._enabled_checks:
                extras.append(scan_dns_interception(namespace=ns)[1])
                extras.append(scan_external_connections(namespace=ns)[1])
                extras.append(scan_service_mesh(namespace=ns)[1])
            for extra_findings in extras:
                for severity in all_pod_findings:
                    all_pod_findings[severity].extend(extra_findings.get(severity, []))

        # Log scan
        if "logs" in args._enabled_checks:
            log_summary, checked_patterns, log_warning = scan_logs(
                namespace=ns,
                all_namespaces=False,
                custom_patterns_file=args.log_patterns,
                log_tail=args.log_tail,
                parallel_workers=args.parallel_workers,
                max_pods=args.max_pods,
            )
            if log_warning:
                all_warnings.append(f"{ns}: {log_warning}")

            # Extract log findings
            if "Pod '" in log_summary:
                for line in log_summary.split("\n"):
                    if line.startswith("- Pod"):
                        all_log_findings.append(line)

        total_pods_scanned += len(pods)

    # Generate final aggregated report
    print("\n" + "=" * 70, file=sys.stderr)
    print("CLUSTER-WIDE SCAN COMPLETE", file=sys.stderr)
    print("=" * 70, file=sys.stderr)
    print("📊 Statistics:", file=sys.stderr)
    print(f"   - Namespaces scanned: {total_namespaces}", file=sys.stderr)
    print(f"   - Total pods scanned: {total_pods_scanned}", file=sys.stderr)

    # Count total issues
    total_issues = sum(len(findings) for findings in all_pod_findings.values()) + len(all_log_findings)
    print(f"   - Total issues found: {total_issues}", file=sys.stderr)

    # Display results
    print("\n" + "=" * 70)
    print("CLUSTER-WIDE SECURITY SCAN RESULTS")
    print("=" * 70 + "\n")

    if args.scan_pods and any(all_pod_findings.values()):
        print("\n--- POD SECURITY FINDINGS (All Namespaces) ---\n")
        for severity in ["CRITICAL", "IMPORTANT", "MODERATE", "LOW", "INFO"]:
            if all_pod_findings[severity]:
                print(f"\n### {severity} ({len(all_pod_findings[severity])} issues)\n")

                # Apply truncation if not full_output
                findings_to_show = all_pod_findings[severity] if args.full_output else all_pod_findings[severity][:50]
                for finding in findings_to_show:
                    print(finding)

                if not args.full_output and len(all_pod_findings[severity]) > 50:
                    print(f"... and {len(all_pod_findings[severity]) - 50} more {severity} findings")
                    print("(Use --full-output to see all findings)")

    if args.scan_logs and all_log_findings:
        print("\n--- LOG SCAN FINDINGS (All Namespaces) ---\n")
        findings_to_show = all_log_findings if args.full_output else all_log_findings[:50]
        for finding in findings_to_show:
            print(finding)

        if not args.full_output and len(all_log_findings) > 50:
            print(f"... and {len(all_log_findings) - 50} more log findings")
            print("(Use --full-output to see all findings)")

    if all_warnings:
        print(f"\n⚠️  Warnings ({len(all_warnings)}):")
        for warning in all_warnings[:10]:
            print(f"   {warning}")
        if len(all_warnings) > 10:
            print(f"   ... and {len(all_warnings) - 10} more warnings")

    # Generate SARIF output if requested (namespace-batch mode)
    if args.sarif:
        namespace_info = _namespace_info(args)
        log_summary_combined = "\n".join(all_log_findings) if all_log_findings else ""
        sarif_output = convert_to_sarif(all_pod_findings, log_summary_combined, namespace_info, scan_metadata)

        write_sarif_output(sarif_output, args.sarif_output)

    if args.json_output:
        log_summary_for_json = "\n".join(all_log_findings) if all_log_findings else ""
        write_json_output(args, all_pod_findings, log_summary_for_json, _namespace_info(args), scan_metadata)

    # Save to file if requested
    if args.output:
        try:
            log_combined = "\n".join(all_log_findings) if all_log_findings else ""
            report = format_markdown_report(
                scan_metadata=scan_metadata,
                pod_security_findings=all_pod_findings if args.scan_pods else {},
                log_summary=log_combined,
                namespace_info=_namespace_info(args),
                full_output=args.full_output,
            )
            with open(args.output, "w") as f:
                f.write(report)
            print(f"\n✅ Report saved to: {args.output}", file=sys.stderr)
        except OSError as e:
            print(f"\n❌ Error saving file: {e}", file=sys.stderr)

    print("\n" + "=" * 70)
    print("ℹ️  Namespace-batched mode: AI analysis was not performed (offline mode).")
    print("   To use AI analysis, run without --namespace-batch.")
    print("=" * 70)

    return all_pod_findings, all_log_findings


def main():
    args = _parse_args()

    scan_start = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")

    # Initialize internal output flags from --format
    args.sarif = False
    args.sarif_output = None
    args.json_output = False
    args.json_output_file = None
    args._suppress_console = False
    if args.output_format == "sarif":
        args.sarif = True
        if args.output:
            args.sarif_output = args.output
            args.output = None
        else:
            args._suppress_console = True
    elif args.output_format == "json":
        args.json_output = True
        if args.output:
            args.json_output_file = args.output
            args.output = None
        else:
            args._suppress_console = True
    elif args.output_format == "all" and args.output:
        base = args.output.rsplit(".", 1)[0] if "." in args.output else args.output
        args.sarif = True
        args.sarif_output = f"{base}.sarif"
        args.json_output = True
        args.json_output_file = f"{base}.json"
        args.output = f"{base}.md"

    # Build enabled checks set
    # PSA checks skipped on OpenShift — SCCs handle enforcement, PSA labels are typically 'privileged'
    ALL_CHECKS = {"pods", "logs", "network", "psa", "scc", "events", "recon", "rbac", "active", "tenant"}
    if OC == "oc":
        DEFAULT_CHECKS = {"pods", "logs", "network", "scc", "events", "recon", "rbac"}
    else:
        DEFAULT_CHECKS = {"pods", "logs", "network", "psa", "events", "recon", "rbac"}

    if args.checks and args.skip:
        print("❌ Error: --checks and --skip are mutually exclusive", file=sys.stderr)
        sys.exit(1)

    if args.checks:
        requested = set(c.strip() for c in args.checks.split(","))
        invalid = requested - ALL_CHECKS
        if invalid:
            print(
                f"❌ Error: Unknown check(s): {', '.join(invalid)}. Valid: {', '.join(sorted(ALL_CHECKS))}",
                file=sys.stderr,
            )
            sys.exit(1)
        args._enabled_checks = requested
    elif args.skip:
        skipped = set(c.strip() for c in args.skip.split(","))
        invalid = skipped - ALL_CHECKS
        if invalid:
            print(
                f"❌ Error: Unknown check(s) to skip: {', '.join(invalid)}. Valid: {', '.join(sorted(ALL_CHECKS))}",
                file=sys.stderr,
            )
            sys.exit(1)
        args._enabled_checks = DEFAULT_CHECKS - skipped
    else:
        args._enabled_checks = set(DEFAULT_CHECKS)

    # --active-recon adds active check to enabled set
    if args.active_recon:
        args._enabled_checks.add("active")

    # --tenant-isolation adds tenant check to enabled set
    if getattr(args, "tenant_isolation", False) or getattr(args, "tenant_test", False):
        args._enabled_checks.add("tenant")

    # Set scan flags from enabled checks for downstream compatibility
    args.scan_pods = "pods" in args._enabled_checks
    args.scan_logs = "logs" in args._enabled_checks

    if getattr(args, "quick", False):
        args.checks = "recon"
        args.offline_only = True
        args.target_brief = True
        print("⚡ Quick recon mode: attack surface enumeration with testing guidance", file=sys.stderr)

    if getattr(args, "full", False):
        args.verify = True
        args.attack_paths = True
        args.target_brief = True
        args.active_recon = True
        args.tenant_isolation = True
        args._enabled_checks.add("active")
        args._enabled_checks.add("tenant")
        if args.output_format == "markdown":
            args.output_format = "all"
        print("📋 Full assessment mode: verify + attack-paths + active-recon + tenant-isolation + target-brief", file=sys.stderr)

    if getattr(args, "exploit", False):
        if not args.operator:
            print("❌ Error: --exploit requires --operator", file=sys.stderr)
            sys.exit(1)
        args.prove_exploit = True
        args.test_persistence = True
        print("💥 Exploit mode: prove-exploit + test-persistence", file=sys.stderr)

    if getattr(args, "comprehensive", False):
        if not args.operator:
            print("❌ Error: --comprehensive requires --operator", file=sys.stderr)
            sys.exit(1)
        args.auto_engage = True

    if getattr(args, "auto_engage", False):
        if not args.operator:
            print("❌ Error: --auto-engage requires --operator", file=sys.stderr)
            sys.exit(1)
        args.verify = True
        args.attack_paths = True
        args.prove_exploit = True
        args.test_persistence = True
        args.target_brief = True
        args.active_recon = True
        args.tenant_isolation = True
        args._enabled_checks.add("active")
        args._enabled_checks.add("tenant")
        args.save_engagement = True
        if not args.output:
            args.output = f"engagement-{args.operator}"
        if args.output_format == "markdown":
            args.output_format = "all"

        if getattr(args, "comprehensive", False):
            args.tenant_test = True
            args.online_enrich = True
            print(
                "🔥 Comprehensive mode: ALL checks — scan → verify → attack-paths → active-recon → "
                "tenant-isolation → tenant-test → online-enrich → "
                "prove-exploit → test-persistence → report",
                file=sys.stderr,
            )
        else:
            print(
                "🤖 Auto-engage mode: scan → verify → attack-paths → active-recon → prove-exploit → test-persistence → report",
                file=sys.stderr,
            )

    config = load_config(args.config)
    model = args.model or config.get("model") or DEFAULT_MODEL

    # SMART DEFAULTS: Auto-optimize for full cluster scans
    if args.all_namespaces:
        # Quick cluster size check
        try:
            pod_count_cmd = [OC, "get", "pods", "-A", "--no-headers", "2>/dev/null", "|", "wc", "-l"]
            # Use shell=True for pipe
            pod_count_output = subprocess.check_output(" ".join(pod_count_cmd), shell=True, stderr=subprocess.DEVNULL)
            total_pods = int(pod_count_output.decode().strip())
        except (subprocess.CalledProcessError, ValueError, OSError):
            total_pods = 0

        print(f"\n🔍 Detected {total_pods} pods in cluster", file=sys.stderr)

        # Auto-enable namespace-batch for large offline scans
        if total_pods >= 200 and not args.namespace_batch and args.offline_only:
            print(
                f"💡 Auto-enabling --namespace-batch mode for optimal performance ({total_pods} pods)", file=sys.stderr
            )
            args.namespace_batch = True

        # Auto-tune parallel workers based on cluster size
        if args.parallel_workers == 10:  # User didn't override
            if total_pods > 500:
                args.parallel_workers = 20
                print(f"💡 Auto-tuning parallel workers to {args.parallel_workers} (large cluster)", file=sys.stderr)
            elif total_pods > 200:
                args.parallel_workers = 15
                print(f"💡 Auto-tuning parallel workers to {args.parallel_workers} (medium cluster)", file=sys.stderr)

        print("", file=sys.stderr)

    # Get API key for AI analysis; gracefully fall back to offline if not found
    if args.offline_only or args.list_operators:
        api_key = None
    else:
        api_key = get_api_key(config)
        if not api_key:
            print(
                "ℹ️  No GEMINI_API_KEY found. Running offline. In Claude Code, use MCP tools for AI analysis.",
                file=sys.stderr,
            )
            args.offline_only = True

    scan_metadata = collect_scan_metadata(args, scan_start)

    # Engagement state management
    engagement = None
    if hasattr(args, "resume") and args.resume:
        from mango.engagement import EngagementState

        engagement = EngagementState.load(args.engagement_dir)
        if engagement:
            s = engagement.summary()
            print(
                f"📂 Resuming engagement: {s['sessions']} prior session(s), "
                f"{s['total_findings']} findings, {s['confirmed']} confirmed",
                file=sys.stderr,
            )
        else:
            print("ℹ️  No prior engagement found. Starting fresh.", file=sys.stderr)

    if hasattr(args, "save_engagement") and args.save_engagement:
        from mango.engagement import EngagementState

        if engagement is None:
            engagement = EngagementState(path=args.engagement_dir)
        target = args.operator or args.namespace or "cluster"
        engagement.start_session(target=target, args_str=" ".join(sys.argv[1:]))

    if hasattr(args, "note") and args.note and engagement is not None:
        engagement.add_note(args.note)
        print("📝 Note added to engagement", file=sys.stderr)

    # Attach engagement to args so scan functions can access it
    args._engagement = engagement

    # LIST OPERATORS: enumerate and exit
    if args.list_operators:
        _run_list_operators(args)

    def _emergency_save_engagement():
        """Auto-save engagement state on interrupt or crash."""
        if engagement is not None:
            try:
                engagement.end_session()
                state_file = engagement.save()
                print(f"\n⚠️  Engagement state auto-saved to: {state_file}", file=sys.stderr)
            except Exception:
                pass

    try:
        _run_scan_dispatch(args, api_key, config, model, scan_metadata)
    except KeyboardInterrupt:
        _emergency_save_engagement()
        print("\n⚠️  Scan interrupted.", file=sys.stderr)
        sys.exit(130)
    except (subprocess.CalledProcessError, OSError) as exc:
        _emergency_save_engagement()
        print(f"\n❌ Cluster error: {exc}", file=sys.stderr)
        print("   Engagement state saved. Resume with --resume.", file=sys.stderr)
        sys.exit(1)


def _run_scan_dispatch(args, api_key, config, model, scan_metadata):
    """Dispatch to the appropriate scan mode."""
    # MULTI-OPERATOR MODE: scan all operators and find cross-operator chains
    if hasattr(args, "scan_all_operators") and args.scan_all_operators:
        from mango.scanners.multi_operator import format_multi_operator_report, scan_all_operators

        summary, profiles, cross_findings = scan_all_operators(
            namespace=args.namespace if args.namespace != "default" else None
        )
        print(summary)

        if args.output:
            report = format_multi_operator_report(profiles, cross_findings)
            scan_metadata["scan_end"] = datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
            with open(args.output, "w") as f:
                f.write("# Multi-Operator Security Assessment\n\n")
                f.write(format_metadata_header(scan_metadata) + "\n")
                f.write(report)
            print(f"✅ Report saved to: {args.output}")

        for sev in ["CRITICAL", "IMPORTANT", "MODERATE", "LOW"]:
            for finding in cross_findings.get(sev, []):
                print(finding)
        sys.exit(0)

    # OPERATOR MODE: Discover operator scope, then run scans across all discovered namespaces
    if args.operator:
        _run_operator_scan(args, api_key, config, scan_metadata)

    # NAMESPACE-BATCHED MODE: Optimized for large cluster scans
    if args.namespace_batch:
        if not args.all_namespaces:
            print("❌ Error: --namespace-batch requires -A/--all-namespaces", file=sys.stderr)
            sys.exit(1)
        if not args.offline_only:
            print("ℹ️  Note: --namespace-batch works best with --offline-only mode", file=sys.stderr)
            print("   AI analysis is not performed in namespace-batch mode", file=sys.stderr)

        # Force offline mode for namespace-batch
        args.offline_only = True
        api_key = None

        # Run optimized namespace-batched scan
        batch_findings, batch_log_findings = scan_namespace_batched(args, api_key, model, scan_metadata)

        if args.fail_on:
            log_text = "\n".join(batch_log_findings) if batch_log_findings else ""
            should_fail, fail_msg = check_fail_on_policy(args.fail_on, batch_findings, log_text)
            if should_fail:
                print(f"\n{fail_msg}", file=sys.stderr)
                sys.exit(2)
        sys.exit(0)

    # Run scan data collection (shared between offline and AI paths)
    audit_warnings = []
    external_surface_data = None

    event_summary, event_warning = get_event_summary(
        namespace=args.namespace if not args.all_namespaces else None, all_namespaces=args.all_namespaces
    )
    if event_warning:
        audit_warnings.append(event_warning)

    log_summary = ""
    checked_patterns = []
    if args.scan_logs:
        log_summary, checked_patterns, log_warning = scan_logs(
            namespace=args.namespace if not args.all_namespaces else None,
            all_namespaces=args.all_namespaces,
            custom_patterns_file=args.log_patterns,
            log_tail=args.log_tail,
            parallel_workers=args.parallel_workers,
            max_pods=args.max_pods,
        )
        if log_warning:
            audit_warnings.append(log_warning)

    pod_security_summary = ""
    pod_security_findings = {"CRITICAL": [], "IMPORTANT": [], "MODERATE": [], "LOW": [], "INFO": []}
    ns_arg = args.namespace if not args.all_namespaces else None
    ns_all = args.all_namespaces

    if "pods" in args._enabled_checks:
        pod_security_summary, pod_security_findings, pod_warning = scan_pod_security(
            namespace=ns_arg,
            all_namespaces=ns_all,
            full_output=args.full_output,
            max_pods=args.max_pods,
        )
        if pod_warning:
            audit_warnings.append(pod_warning)

    def _merge_findings(summary_str, findings_dict, warning):
        nonlocal pod_security_summary
        if warning:
            audit_warnings.append(warning)
        for sev in pod_security_findings:
            pod_security_findings[sev].extend(findings_dict.get(sev, []))
        if summary_str:
            pod_security_summary += "\n" + summary_str

    if "network" in args._enabled_checks:
        _merge_findings(*scan_network_policies(namespace=ns_arg, all_namespaces=ns_all))

    if "psa" in args._enabled_checks:
        _merge_findings(*scan_psa_labels(namespace=ns_arg, all_namespaces=ns_all))

    if "scc" in args._enabled_checks:
        _merge_findings(*scan_scc_usage(namespace=ns_arg, all_namespaces=ns_all))

    if "rbac" in args._enabled_checks:
        _merge_findings(*scan_rbac(namespace=ns_arg, all_namespaces=ns_all))
        _merge_findings(*scan_configmap_content(namespace=ns_arg, all_namespaces=ns_all))
        _merge_findings(*scan_finalizers_and_leases(namespace=ns_arg, all_namespaces=ns_all))
        _merge_findings(*scan_advanced_permissions(namespace=ns_arg, all_namespaces=ns_all))
        _merge_findings(*scan_cluster_security(namespace=ns_arg, all_namespaces=ns_all))
        _merge_findings(*scan_admission_enforcement(namespace=ns_arg, all_namespaces=ns_all))
        _merge_findings(*scan_oauth_config())
        _merge_findings(*scan_token_lifetime(namespace=ns_arg, all_namespaces=ns_all))

        from mango.scanners.control_plane import scan_control_plane, scan_managed_service_attacks

        _merge_findings(*scan_control_plane(namespace=ns_arg, all_namespaces=ns_all))
        _merge_findings(*scan_managed_service_attacks(namespace=ns_arg, all_namespaces=ns_all))

    if "network" in args._enabled_checks:
        _merge_findings(*scan_dns_interception(namespace=ns_arg, all_namespaces=ns_all))
        _merge_findings(*scan_external_connections(namespace=ns_arg, all_namespaces=ns_all))
        _merge_findings(*scan_service_mesh(namespace=ns_arg, all_namespaces=ns_all))

    if getattr(args, "external_surface", False) or args.all_namespaces:
        from mango.scanners.external_surface import scan_external_surface

        external_surface_data = scan_external_surface(
            namespace=ns_arg,
            all_namespaces=ns_all,
            cluster_wide=getattr(args, "external_surface", False),
        )

    if "active" in args._enabled_checks:
        if args.dry_run:
            run_active_recon(
                ns_arg or "default",
                args.recon_image,
                args.recon_timeout,
                dry_run=True,
                port_scan_scope=args.port_scan_scope,
            )
            sys.exit(0)
        _merge_findings(
            *run_active_recon(
                ns_arg or "default",
                args.recon_image,
                args.recon_timeout,
                port_scan_scope=args.port_scan_scope,
                online_enrich=getattr(args, "online_enrich", False),
            )
        )

    if "tenant" in args._enabled_checks:
        from mango.scanners.tenant import run_simulated_attacker_tenant, scan_tenant_isolation

        if getattr(args, "tenant_isolation", False):
            _merge_findings(
                *scan_tenant_isolation(
                    namespace=ns_arg,
                    tenant_namespaces=getattr(args, "tenant_namespaces", None),
                    all_namespaces=ns_all,
                )
            )
        if getattr(args, "tenant_test", False):
            _merge_findings(
                *run_simulated_attacker_tenant(
                    target_ns=ns_arg or "default",
                    tenant_ns=getattr(args, "tenant_ns", None),
                    image=args.recon_image,
                    timeout=args.recon_timeout,
                    dry_run=args.dry_run,
                )
            )

    # Verify findings and build attack paths (namespace path)
    ns_info = _namespace_info(args)
    verified = None
    if hasattr(args, "verify") and args.verify:
        json_data = convert_to_json(pod_security_findings, log_summary or "", ns_info)
        if json_data.get("findings"):
            verified = verify_findings(json_data["findings"])
            confirmed = sum(1 for f in verified if f.get("verification_status") == "CONFIRMED")
            print(f"   ✅ {confirmed} CONFIRMED, ⚠️  {len(verified) - confirmed} POTENTIAL", file=sys.stderr)

    paths = None
    if hasattr(args, "attack_paths") and args.attack_paths:
        json_data = json_data if verified else convert_to_json(pod_security_findings, log_summary or "", ns_info)
        if json_data.get("findings"):
            paths = build_attack_paths(json_data["findings"])
            if paths:
                print(f"   🎯 {len(paths)} attack path(s) identified", file=sys.stderr)

    # OFFLINE-ONLY MODE: Print results and exit
    if args.offline_only:
        _run_offline_scan(
            args,
            scan_metadata,
            pod_security_findings,
            pod_security_summary,
            log_summary,
            checked_patterns,
            event_summary,
            audit_warnings,
            external_surface=external_surface_data,
            verified_findings=verified,
            attack_paths=paths,
        )

    # AI MODE: Gather resources, query Gemini, generate report
    _run_ai_scan(
        args,
        api_key,
        config,
        scan_metadata,
        pod_security_findings,
        pod_security_summary,
        log_summary,
        event_summary,
        checked_patterns,
    )


if __name__ == "__main__":
    main()
