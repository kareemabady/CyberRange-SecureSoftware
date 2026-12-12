import argparse
import sys
from typing import Dict, List

from security_agent.analyzer import (
    analyze_and_correlate,
    get_pr_diff_lines,
    load_false_positives,
)
from security_agent.reporter import write_reports
from security_agent.scanners import (
    run_bandit,
    run_contextual_ast_scanner,
    run_pip_audit,
    run_semgrep,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberRange PR Security Review Agent")
    parser.add_argument("--base", default="HEAD~1", help="Base git ref/SHA for PR diff")
    parser.add_argument("--head", default="HEAD", help="Head git ref/SHA for PR diff")
    parser.add_argument("--output-dir", default="security_reports", help="Directory for Markdown/JSON reports")
    args = parser.parse_args()

    changed_lines_map, diff_summary = get_pr_diff_lines(args.base, args.head)
    target_files: List[str] = sorted(changed_lines_map.keys())

    raw_findings = []
    scanner_statuses: Dict[str, Dict[str, str]] = {}

    for name, runner in [
        ("bandit", run_bandit),
        ("pip-audit", run_pip_audit),
        ("semgrep", run_semgrep),
        ("cyberrange-ast", run_contextual_ast_scanner),
    ]:
        findings, status = runner(target_files)
        raw_findings.extend(findings)
        scanner_statuses[name] = status

    fp_records = load_false_positives()
    correlated = analyze_and_correlate(raw_findings, changed_lines_map, fp_records)

    write_reports(
        output_dir=args.output_dir,
        base_ref=args.base,
        head_ref=args.head,
        diff_summary=diff_summary,
        scanner_statuses=scanner_statuses,
        findings=correlated,
    )

    print(f"[SecurityAgent] Completed PR review ({args.base}..{args.head}). Findings: {len(correlated)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())