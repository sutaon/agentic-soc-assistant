from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import get_settings
from .data_access import load_alert
from .eval.offline import OfflineEvaluator
from .workflow import AgenticSOCSystem


def configure_utf8_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentic-soc", description="Agentic SOC assistant")
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("run-demo", help="Run the demo triage flow on a sample alert")
    alert_source = demo.add_mutually_exclusive_group()
    alert_source.add_argument(
        "--alert",
        type=Path,
    )
    alert_source.add_argument(
        "--sample",
        choices=(
            "credential_stuffing",
            "web_shell",
            "cisa_moveit",
            "panos_kev_exposure",
            "kev_only_unknown_asset",
            "single_failed_login",
        ),
        default="credential_stuffing",
    )
    demo.add_argument("--auto-approve", action="store_true")

    subparsers.add_parser("serve-mcp", help="Run the MCP server")

    api = subparsers.add_parser("serve-api", help="Run the self-hosted HTTP API")
    api.add_argument("--host", default=get_settings().api_host)
    api.add_argument("--port", type=int, default=get_settings().api_port)

    eval_cmd = subparsers.add_parser("eval", help="Run the offline evaluation")
    eval_cmd.add_argument(
        "--dataset", type=Path, default=get_settings().data_dir / "eval" / "triage_cases.jsonl"
    )

    sync_intel = subparsers.add_parser(
        "sync-intel",
        help="Fetch an auditable CISA KEV snapshot for offline triage",
    )
    sync_intel.add_argument(
        "--output",
        type=Path,
        default=Path.cwd() / "threat-intel" / "cisa-kev.json",
    )
    sync_intel.add_argument(
        "--cve",
        action="append",
        default=[],
        help="Limit the snapshot to a CVE ID; repeat for multiple IDs",
    )
    sync_intel.add_argument("--timeout-seconds", type=float, default=20.0)
    eval_cmd.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit non-zero when an evaluation metric is below its threshold",
    )

    return parser


def cmd_run_demo(args: argparse.Namespace) -> int:
    settings = get_settings()
    settings.require_approval = not args.auto_approve
    system = AgenticSOCSystem.create(settings)
    alert_path = args.alert or settings.data_dir / "sample_alerts" / f"{args.sample}.json"
    alert = load_alert(alert_path)
    report = system.triage(alert)
    print(report.markdown)
    print(json.dumps(report.model_dump(), ensure_ascii=False, indent=2, default=str))
    return 0


def cmd_serve_mcp(_: argparse.Namespace) -> int:
    from .mcp_server import main

    main()
    return 0


def cmd_serve_api(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("agentic_soc.api:app", host=args.host, port=args.port)
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    system = AgenticSOCSystem.create()
    evaluator = OfflineEvaluator(system, args.dataset)
    result = evaluator.evaluate()
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    if args.fail_on_regression and not result["passed"]:
        return 1
    return 0


def cmd_sync_intel(args: argparse.Namespace) -> int:
    from .threat_intel import sync_cisa_kev

    try:
        snapshot = sync_cisa_kev(
            args.output,
            args.cve or None,
            timeout_seconds=args.timeout_seconds,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"sync-intel failed: {exc}", file=sys.stderr)
        return 1
    result = {
        "output": str(args.output.resolve()),
        "source": snapshot.source_name,
        "source_url": snapshot.source_url,
        "catalog_version": snapshot.catalog_version,
        "catalog_released_at": snapshot.catalog_released_at,
        "fetched_at": snapshot.fetched_at,
        "content_sha256": snapshot.content_sha256,
        "record_count": len(snapshot.records),
        "cve_ids": [record.cve_id for record in snapshot.records],
        "missing_cve_ids": snapshot.missing_cve_ids,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 2 if snapshot.missing_cve_ids else 0


def main() -> int:
    configure_utf8_output()
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "run-demo":
        return cmd_run_demo(args)
    if args.command == "serve-mcp":
        return cmd_serve_mcp(args)
    if args.command == "serve-api":
        return cmd_serve_api(args)
    if args.command == "eval":
        return cmd_eval(args)
    if args.command == "sync-intel":
        return cmd_sync_intel(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
