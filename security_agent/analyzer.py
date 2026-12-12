import json
import os
import re
import subprocess
from typing import Any, Dict, List, Set, Tuple


STRIDE_RULES: Dict[str, Tuple[str, str, str, str]] = {
    "89": (
        "Tampering / Information Disclosure / Elevation of Privilege",
        "SQL Injection lets untrusted input alter database query logic, read sensitive records, or hijack admin accounts.",
        "Full database compromise, unauthorized flag extraction, and administrative takeover.",
        "Use parameterized queries with '?' placeholders instead of string formatting.",
    ),
    "79": (
        "Spoofing / Elevation of Privilege",
        "Stored Cross-Site Scripting executes attacker-controlled JavaScript inside an administrator's authenticated session.",
        "Session hijacking, unauthorized actions on behalf of admins, and scoreboard tampering.",
        "Remove '| safe' and rely on Jinja2's default contextual HTML auto-escaping.",
    ),
    "22": (
        "Information Disclosure",
        "Path Traversal allows attackers to escape intended directories and read arbitrary server files.",
        "Disclosure of source code, SQLite database files, and environment secrets.",
        "Sanitize filenames with secure_filename()/os.path.basename() and serve via send_from_directory().",
    ),
    "798": (
        "Spoofing / Elevation of Privilege",
        "A static hardcoded secret key allows attackers to forge valid Flask session cookies for any role.",
        "Complete authentication bypass and impersonation of administrators.",
        "Load SECRET_KEY from environment variables or generate cryptographically random bytes via secrets.token_hex(32).",
    ),
    "1395": (
        "Tampering / Elevation of Privilege",
        "Using third-party packages with known CVEs exposes the runtime to documented exploit chains.",
        "Remote code execution, denial of service, or authentication flaws depending on the advisory.",
        "Upgrade the affected dependency to a patched version pinned in requirements.txt.",
    ),
}


def get_pr_diff_lines(base_ref: str, head_ref: str) -> Tuple[Dict[str, Set[int]], str]:
    """Return {normalized_file_path: set_of_changed_line_numbers} from git diff."""
    try:
        proc = subprocess.run(
            ["git", "diff", "-U0", base_ref, head_ref],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return {}, f"git diff failed ({proc.stderr.strip()}); falling back to empty diff."

        changed: Dict[str, Set[int]] = {}
        current_file = None
        hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

        for line in proc.stdout.splitlines():
            if line.startswith("+++ b/"):
                current_file = line[6:].strip().replace("\\", "/")
                changed.setdefault(current_file, set())
            elif line.startswith("@@ ") and current_file:
                m = hunk_re.match(line)
                if m:
                    start = int(m.group(1))
                    count = int(m.group(2)) if m.group(2) is not None else 1
                    if count == 0:
                        changed[current_file].add(start)
                    else:
                        for ln in range(start, start + count):
                            changed[current_file].add(ln)

        return changed, f"Parsed diff between {base_ref} and {head_ref} ({len(changed)} file(s))."
    except Exception as exc:
        return {}, f"Error running git diff: {exc}"


def load_false_positives(fp_path: str = "security_agent/false_positives.json") -> List[Dict[str, Any]]:
    if not os.path.exists(fp_path):
        return []
    try:
        with open(fp_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data.get("reviewed_false_positives", [])
    except Exception:
        return []


def read_code_context(filepath: str, line_no: int, radius: int = 2) -> str:
    if not os.path.exists(filepath) or line_no <= 0:
        return ""
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        start = max(0, line_no - 1 - radius)
        end = min(len(lines), line_no + radius)
        snippet = []
        for idx in range(start, end):
            marker = ">>" if (idx + 1) == line_no else "  "
            snippet.append(f"{marker} {idx + 1}: {lines[idx].rstrip()}")
        return "\n".join(snippet)
    except OSError:
        return ""


def _map_stride(cwe: str, title: str, message: str) -> Tuple[str, str, str, str]:
    clean_cwe = re.sub(r"\D", "", str(cwe))
    if clean_cwe in STRIDE_RULES:
        return STRIDE_RULES[clean_cwe]

    combined = f"{title} {message}".lower()
    if "sql" in combined:
        return STRIDE_RULES["89"]
    if "xss" in combined or "escape" in combined or "safe" in combined:
        return STRIDE_RULES["79"]
    if "path" in combined or "traversal" in combined:
        return STRIDE_RULES["22"]
    if "secret" in combined or "hardcoded" in combined or "password" in combined:
        return STRIDE_RULES["798"]

    return (
        "Tampering / Information Disclosure",
        "Insecure coding pattern in modified PR lines may allow unauthorized data manipulation or exposure.",
        "Potential degradation of application confidentiality or integrity.",
        "Review the flagged code context and apply strict input validation and least-privilege controls.",
    )


def analyze_and_correlate(
    raw_findings: List[Dict[str, Any]],
    changed_lines_map: Dict[str, Set[int]],
    fp_records: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    # 1. Filter strictly to files and lines modified in the PR (±2 line window)
    pr_scoped: List[Dict[str, Any]] = []
    for item in raw_findings:
        fpath = item["file"].replace("\\", "/").lstrip("./")
        if fpath not in changed_lines_map:
            continue
        changed_set = changed_lines_map[fpath]
        line_no = item["line"]
        if not changed_set or any(abs(line_no - cl) <= 2 for cl in changed_set):
            item["file"] = fpath
            pr_scoped.append(item)

    # 2. Correlate & deduplicate findings on the same file + line neighborhood + CWE/category
    grouped: Dict[str, Dict[str, Any]] = {}
    for item in pr_scoped:
        cwe_key = re.sub(r"\D", "", str(item.get("cwe", ""))) or item["rule_id"]
        bucket_line = (item["line"] // 3) * 3
        corr_key = f"{item['file']}:{bucket_line}:{cwe_key}"

        if corr_key not in grouped:
            grouped[corr_key] = {
                "scanners": [item["scanner"]],
                "rule_ids": [item["rule_id"]],
                "title": item["title"],
                "file": item["file"],
                "line": item["line"],
                "severity": item["raw_severity"],
                "confidence": item["raw_confidence"],
                "messages": [item["message"]],
                "cwe": item.get("cwe", ""),
            }
        else:
            existing = grouped[corr_key]
            if item["scanner"] not in existing["scanners"]:
                existing["scanners"].append(item["scanner"])
            if item["rule_id"] not in existing["rule_ids"]:
                existing["rule_ids"].append(item["rule_id"])
            if item["message"] not in existing["messages"]:
                existing["messages"].append(item["message"])
            # Multiple scanners agreeing increases confidence
            if len(existing["scanners"]) > 1:
                existing["confidence"] = "HIGH"
            if item["raw_severity"] == "CRITICAL":
                existing["severity"] = "CRITICAL"

    # 3. Contextual validation, false-positive check, and STRIDE enrichment
    final_findings: List[Dict[str, Any]] = []
    for idx, (_, grp) in enumerate(sorted(grouped.items()), start=1):
        snippet = read_code_context(grp["file"], grp["line"])
        stride_cat, stride_reason, impact, remediation = _map_stride(
            grp["cwe"], grp["title"], " ".join(grp["messages"])
        )

        # Check human-approved false positives
        matched_fp = None
        for fp in fp_records:
            if fp.get("rule_id") in grp["rule_ids"] and grp["file"].startswith(fp.get("file_scope", "")):
                matched_fp = fp
                break

        # Contextual heuristic check (e.g., parameterized '?' query already present)
        likely_fp = False
        fp_note = ""
        if matched_fp:
            likely_fp = True
            fp_note = f"Matched human-approved false positive ({matched_fp['fingerprint']}): {matched_fp['reason']}"
        elif grp["file"].startswith("tests/") and "B101" in grp["rule_ids"]:
            likely_fp = True
            fp_note = "Contextual validation: assert statement resides inside pytest test suite."
        elif "SQL" in grp["title"].upper() and "?" in snippet and "f\"" not in snippet and "f'" not in snippet:
            likely_fp = True
            fp_note = "Contextual validation: SQL query uses parameterized '?' placeholders."

        review_status = (
            "Suppressed — Human-Approved / Contextual False Positive"
            if likely_fp
            else "Pending Human Review (Actionable)"
        )

        final_findings.append({
            "id": f"SEC-PR-{idx:03d}",
            "title": grp["title"],
            "file": grp["file"],
            "line": grp["line"],
            "severity": "LOW (False Positive)" if likely_fp else grp["severity"],
            "confidence": grp["confidence"],
            "scanners": grp["scanners"],
            "rule_ids": grp["rule_ids"],
            "stride_category": stride_cat,
            "stride_reasoning": stride_reason,
            "evidence": " | ".join(grp["messages"]),
            "code_context": snippet,
            "potential_impact": impact,
            "recommended_remediation": remediation,
            "is_false_positive": likely_fp,
            "false_positive_note": fp_note,
            "human_review_status": review_status,
        })

    return final_findings