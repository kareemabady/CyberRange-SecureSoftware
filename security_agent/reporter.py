import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List


def write_reports(
    output_dir: str,
    base_ref: str,
    head_ref: str,
    diff_summary: str,
    scanner_statuses: Dict[str, Dict[str, str]],
    findings: List[Dict[str, Any]],
) -> None:
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    actionable = [f for f in findings if not f["is_false_positive"]]
    false_positives = [f for f in findings if f["is_false_positive"]]

    payload = {
        "metadata": {
            "generated_at": timestamp,
            "base_ref": base_ref,
            "head_ref": head_ref,
            "diff_summary": diff_summary,
            "human_in_the_loop": "Required — Agent never modifies, commits, or merges code.",
        },
        "scanner_statuses": scanner_statuses,
        "summary": {
            "total_correlated_findings": len(findings),
            "actionable_findings": len(actionable),
            "suppressed_false_positives": len(false_positives),
        },
        "findings": findings,
    }

    json_path = os.path.join(output_dir, "security_review.json")
    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(payload, jf, indent=2)

    md_lines = [
        "# CyberRange Automated PR Security Review Report",
        "",
        f"- **Generated At:** {timestamp}",
        f"- **PR Diff Range:** `{base_ref}` -> `{head_ref}` ({diff_summary})",
        "- **Workflow Policy:** Advisory Only — **Human review and approval required before merge.**",
        "",
        "## 1. Scanner Execution & Coverage Status",
        "",
        "| Scanner | Status | Coverage / Notes |",
        "| :--- | :--- | :--- |",
    ]
    for name, info in scanner_statuses.items():
        md_lines.append(f"| `{name}` | **{info['status']}** | {info['details']} |")

    md_lines.extend([
        "",
        "## 2. Review Summary",
        "",
        f"- **Actionable Findings (Pending Human Review):** {len(actionable)}",
        f"- **Filtered / Human-Approved False Positives:** {len(false_positives)}",
        "",
        "## 3. Detailed Findings",
        "",
    ])

    if not findings:
        md_lines.append("No security issues detected within the modified lines of this Pull Request.")
    else:
        for f in findings:
            md_lines.extend([
                f"### {f['id']}: {f['title']}",
                f"- **File & Line:** `{f['file']}` (Line {f['line']})",
                f"- **Severity & Confidence:** **{f['severity']}** / **{f['confidence']}** (Detected by: `{', '.join(f['scanners'])}`)",
                f"- **STRIDE Mapping:** **{f['stride_category']}** — {f['stride_reasoning']}",
                f"- **Human-Review Status:** `{f['human_review_status']}`",
                f"- **Evidence & Explanation:** {f['evidence']}",
            ])
            if f["false_positive_note"]:
                md_lines.append(f"- **False-Positive Validation:** {f['false_positive_note']}")
            md_lines.extend([
                f"- **Potential Impact:** {f['potential_impact']}",
                f"- **Recommended Remediation:** {f['recommended_remediation']}",
                "",
                "```python",
                f["code_context"] or "# Source context unavailable",
                "```",
                "",
            ])

    md_path = os.path.join(output_dir, "security_review.md")
    with open(md_path, "w", encoding="utf-8") as mf:
        mf.write("\n".join(md_lines))