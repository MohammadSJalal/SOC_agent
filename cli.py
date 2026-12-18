"""CLI entrypoints matching assignment section 6."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from .agent import triage_alert
from .config import get_settings, llm_configured
from .schemas import verdict_to_dict

"""
python -m soc_agent run --input data/alerts.jsonl --output outputs/verdicts.jsonl
python -m soc_agent evaluate --scenarios tests/scenarios.jsonl --report report/report.json
"""

def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")


def cmd_run(args: argparse.Namespace) -> int:
    # The run command is deliberately sequential: each alert becomes one
    # independent verdict/audit pair, with no shared state between alerts.
    if not Path(args.input).is_file():
        print(f"Input file not found: {Path(args.input).resolve()}", file=sys.stderr)
        return 2
    settings = get_settings()
    alerts = _read_jsonl(Path(args.input))
    verdicts: list[dict[str, Any]] = []
    audits: list[dict[str, Any]] = []

    audit_path = Path(args.audit) if args.audit else Path(args.output).with_name("audit.jsonl")
    if llm_configured(settings):
        mode = f"enabled; model={settings.llm_model!r}"
    else:
        mode = "disabled; using rule-based fallback"
    print(f"Loaded {len(alerts)} alerts; LLM {mode}", file=sys.stderr, flush=True)

    for i, alert in enumerate(alerts, 1):
        alert_id = json.dumps(str(alert.get("alert_id", "<missing>")), ensure_ascii=True)

        def trace(message: str) -> None:
            print(f"[{i}/{len(alerts)}] alert={alert_id} {message}", file=sys.stderr, flush=True)

        verdict, audit = triage_alert(
            alert,
            settings=settings,
            approval_token=args.approval_token,
            trace_callback=trace,
        )
        verdicts.append(verdict_to_dict(verdict))
        audits.append(audit)
        if args.verbose:
            print(
                f"[{i}/{len(alerts)}] latency_ms={verdict.latency_ms}; tokens={verdict.tokens_used}",
                file=sys.stderr,
                flush=True,
            )

    _write_jsonl(Path(args.output), verdicts)
    _write_jsonl(audit_path, audits)
    print(f"Wrote {len(verdicts)} verdicts -> {args.output}")
    print(f"Wrote {len(audits)} audit rows -> {audit_path}")
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    # Evaluation is kept outside src/ so production imports stay small.
    # sys.path insertion makes the tests package available for this command.
    # tests/ lives in the project root (two levels above this package), not in src/
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    # Lazy import to keep run path light
    from tests.run_evaluation import evaluate_scenarios  # type: ignore

    report = evaluate_scenarios(
        scenarios_path=Path(args.scenarios),
        report_path=Path(args.report),
        also_markdown=not args.no_markdown,
    )
    print(json.dumps({"summary": report.get("summary", report)}, indent=2)[:2000])
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="soc_agent", description="SOC Triage Agent")
    sub = p.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Triage alerts from JSONL")
    run.add_argument("--input", required=True, help="Input alerts.jsonl")
    run.add_argument("--output", required=True, help="Output verdicts.jsonl")
    run.add_argument("--audit", default=None, help="Audit JSONL path (default: beside output)")
    run.add_argument("--verbose", action="store_true", help="Include latency and token counts in the trace")
    run.add_argument(
        "--approval-token",
        default=None,
        help="Operator approval; actions execute (mock) only if it equals OPERATOR_APPROVAL_TOKEN",
    )
    run.set_defaults(func=cmd_run)

    ev = sub.add_parser("evaluate", help="Run scenario evaluation")
    ev.add_argument("--scenarios", required=True, help="scenarios.jsonl")
    ev.add_argument("--report", required=True, help="report.json output path")
    ev.add_argument("--no-markdown", action="store_true")
    ev.set_defaults(func=cmd_evaluate)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
