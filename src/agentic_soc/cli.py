from __future__ import annotations

import argparse
import json
from pathlib import Path

from .config import get_settings
from .data_access import load_alert
from .eval.offline import OfflineEvaluator
from .workflow import AgenticSOCSystem


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentic-soc", description="Agentic SOC assistant")
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("run-demo", help="Run the demo triage flow on a sample alert")
    demo.add_argument(
        "--alert",
        type=Path,
        default=get_settings().data_dir / "sample_alerts" / "credential_stuffing.json",
    )
    demo.add_argument("--auto-approve", action="store_true")

    subparsers.add_parser("serve-mcp", help="Run the MCP server")

    eval_cmd = subparsers.add_parser("eval", help="Run the offline evaluation")
    eval_cmd.add_argument(
        "--dataset", type=Path, default=get_settings().data_dir / "eval" / "triage_cases.jsonl"
    )

    return parser


def cmd_run_demo(args: argparse.Namespace) -> int:
    settings = get_settings()
    settings.require_approval = not args.auto_approve
    system = AgenticSOCSystem.create(settings)
    alert = load_alert(args.alert)
    report = system.triage(alert)
    print(report.markdown)
    print(json.dumps(report.model_dump(), ensure_ascii=False, indent=2, default=str))
    return 0


def cmd_serve_mcp(_: argparse.Namespace) -> int:
    from .mcp_server import main

    main()
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    system = AgenticSOCSystem.create()
    evaluator = OfflineEvaluator(system, args.dataset)
    result = evaluator.evaluate()
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "run-demo":
        return cmd_run_demo(args)
    if args.command == "serve-mcp":
        return cmd_serve_mcp(args)
    if args.command == "eval":
        return cmd_eval(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
