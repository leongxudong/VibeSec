from __future__ import annotations

import argparse
from pathlib import Path

from vibesec.scanner import materialize_target, scan_path, write_reports
from vibesec.triage import SEVERITY_ORDER, all_triage, write_triage


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vibesec",
        description="Security triage and remediation handoff for rapidly developed applications",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Run the small built-in deterministic POC checks")
    scan.add_argument("target", help="Local path or public GitHub HTTPS URL")
    scan.add_argument("--out", default="./reports", help="Report output directory")

    tri = sub.add_parser("triage", help="Prioritise findings from established scanner JSON/SARIF outputs")
    tri.add_argument("inputs", nargs="+", help="Semgrep JSON, SARIF, Trivy JSON, or VibeSec JSON files")
    tri.add_argument("--out", default="./reports", help="Report output directory")
    tri.add_argument("--limit", type=int, default=10, help="Maximum prioritised findings to show")
    tri.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "info", "unknown"),
                     help="Exit 3 if any finding meets the severity threshold (after writing reports)")
    return parser


def main() -> int:
    args = build_parser().parse_args()

    if args.command == "triage":
        try:
            paths = [Path(x) for x in args.inputs]
            missing = [str(x) for x in paths if not x.is_file()]
            if missing:
                raise ValueError(f"Input file(s) not found: {', '.join(missing)}")
            if args.limit < 1:
                raise ValueError("--limit must be positive")
            findings = all_triage(paths)
            md, js = write_triage(findings, Path(args.out), len(paths), args.limit)
            print(f"VibeSec triage complete: {len(findings)} unique finding(s); {min(len(findings), args.limit)} shown in Markdown")
            print(f"Markdown report: {md}")
            print(f"JSON report:     {js}")
            if args.fail_on and any(SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[args.fail_on] for f in findings):
                print(f"VibeSec policy threshold reached: {args.fail_on}")
                return 3
            return 0
        except (ValueError, OSError) as exc:
            print(f"VibeSec error: {exc}")
            return 1

    temp = None
    try:
        root, temp = materialize_target(args.target)
        result = scan_path(root, target_label=args.target)
        md, js = write_reports(result, Path(args.out))
        print(f"VibeSec POC scan complete: {len(result.findings)} review item(s), {len(result.controls)} control(s) detected")
        print(f"Markdown report: {md}")
        print(f"JSON report:     {js}")
        return 0
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"VibeSec error: {exc}")
        return 1
    finally:
        if temp is not None:
            temp.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
