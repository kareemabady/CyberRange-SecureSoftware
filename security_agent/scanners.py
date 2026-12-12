import ast
import json
import os
import re
import subprocess
from typing import Any, Dict, List, Tuple


def _run_command(cmd: List[str], timeout: int = 60) -> Tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def run_bandit(target_files: List[str]) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    py_files = [f for f in target_files if f.endswith(".py") and os.path.exists(f)]
    if not py_files:
        return [], {"status": "Skipped", "details": "No Python files modified in PR."}

    try:
        code, out, err = _run_command(["bandit", "-f", "json", *py_files])
        if not out.strip():
            return [], {"status": "Error", "details": err.strip() or "Empty output from Bandit."}
        data = json.loads(out)
        results = []
        for item in data.get("results", []):
            results.append({
                "scanner": "bandit",
                "rule_id": item.get("test_id", "BANDIT-UNKNOWN"),
                "title": item.get("test_name", "Bandit Security Issue").replace("_", " ").title(),
                "file": item.get("filename", "").replace("\\", "/").lstrip("./"),
                "line": int(item.get("line_number", 0)),
                "raw_severity": item.get("issue_severity", "MEDIUM").upper(),
                "raw_confidence": item.get("issue_confidence", "MEDIUM").upper(),
                "message": item.get("issue_text", ""),
                "cwe": str(item.get("issue_cwe", {}).get("id", "")),
            })
        return results, {"status": "Completed", "details": f"Scanned {len(py_files)} Python file(s)."}
    except FileNotFoundError:
        return [], {"status": "Unavailable", "details": "bandit binary is not installed in environment."}
    except Exception as exc:
        return [], {"status": "Error", "details": f"Bandit execution failed: {exc}"}


def run_pip_audit(target_files: List[str]) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    req_touched = any(os.path.basename(f) in {"requirements.txt", "pyproject.toml"} for f in target_files)
    if not req_touched and not os.path.exists("requirements.txt"):
        return [], {"status": "Skipped", "details": "No dependency manifest changed or present."}

    try:
        cmd = ["pip-audit", "-f", "json"]
        if os.path.exists("requirements.txt"):
            cmd.extend(["-r", "requirements.txt"])
        code, out, err = _run_command(cmd, timeout=90)
        if not out.strip():
            return [], {"status": "Completed", "details": "No vulnerable packages reported."}
        data = json.loads(out)
        results = []
        for dep in data.get("dependencies", []):
            for vuln in dep.get("vulns", []):
                results.append({
                    "scanner": "pip-audit",
                    "rule_id": vuln.get("id", "PYSEC-UNKNOWN"),
                    "title": f"Vulnerable Dependency: {dep.get('name')}=={dep.get('version')}",
                    "file": "requirements.txt",
                    "line": 1,
                    "raw_severity": "HIGH",
                    "raw_confidence": "HIGH",
                    "message": vuln.get("description", "Known vulnerability in installed package."),
                    "cwe": "CWE-1395",
                })
        return results, {"status": "Completed", "details": "Dependency audit completed successfully."}
    except FileNotFoundError:
        return [], {"status": "Unavailable", "details": "pip-audit is not installed in environment."}
    except Exception as exc:
        return [], {"status": "Error", "details": f"pip-audit failed gracefully: {exc}"}


def run_semgrep(target_files: List[str]) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    existing = [f for f in target_files if os.path.exists(f)]
    if not existing:
        return [], {"status": "Skipped", "details": "No existing target files to scan."}

    try:
        code, out, err = _run_command(["semgrep", "--config", "auto", "--json", "--quiet", *existing], timeout=90)
        if not out.strip():
            return [], {"status": "Error", "details": err.strip() or "Semgrep returned no output."}
        data = json.loads(out)
        results = []
        for item in data.get("results", []):
            results.append({
                "scanner": "semgrep",
                "rule_id": item.get("check_id", "SEMGREP-RULE"),
                "title": item.get("check_id", "").split(".")[-1].replace("-", " ").title(),
                "file": item.get("path", "").replace("\\", "/").lstrip("./"),
                "line": int(item.get("start", {}).get("line", 0)),
                "raw_severity": item.get("extra", {}).get("severity", "WARNING").upper(),
                "raw_confidence": "HIGH",
                "message": item.get("extra", {}).get("message", ""),
                "cwe": "",
            })
        return results, {"status": "Completed", "details": f"Scanned {len(existing)} file(s)."}
    except FileNotFoundError:
        return [], {
            "status": "Unavailable (Not Scanned)",
            "details": "semgrep is not installed in this runner; skipped gracefully without blocking review.",
        }
    except Exception as exc:
        return [], {"status": "Error (Not Scanned)", "details": f"Semgrep failed gracefully: {exc}"}


def run_contextual_ast_scanner(target_files: List[str]) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """Built-in CyberRange domain-aware static & template scanner for correlation."""
    findings: List[Dict[str, Any]] = []
    scanned = 0

    for filepath in target_files:
        if not os.path.exists(filepath):
            continue
        norm_path = filepath.replace("\\", "/")
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except OSError:
            continue

        lines = content.splitlines()
        scanned += 1

        if norm_path.endswith(".html"):
            for idx, line in enumerate(lines, start=1):
                if "|safe" in line.replace(" ", ""):
                    findings.append({
                        "scanner": "cyberrange-ast",
                        "rule_id": "CR-RULE-XSS",
                        "title": "Unescaped Jinja2 Template Output (| safe)",
                        "file": norm_path,
                        "line": idx,
                        "raw_severity": "HIGH",
                        "raw_confidence": "HIGH",
                        "message": "Jinja2 '| safe' filter disables HTML auto-escaping and can expose Stored XSS.",
                        "cwe": "CWE-79",
                    })

        if norm_path.endswith(".py"):
            for idx, line in enumerate(lines, start=1):
                if re.search(r'\.execute\(\s*f["\']', line):
                    findings.append({
                        "scanner": "cyberrange-ast",
                        "rule_id": "CR-RULE-SQLI",
                        "title": "Formatted SQL Query Execution (f-string)",
                        "file": norm_path,
                        "line": idx,
                        "raw_severity": "CRITICAL",
                        "raw_confidence": "HIGH",
                        "message": "Dynamic f-string interpolation inside SQL execute() enables SQL Injection.",
                        "cwe": "CWE-89",
                    })
                if re.search(r'secret_key\s*=\s*["\'][^"\']+["\']', line, re.IGNORECASE):
                    findings.append({
                        "scanner": "cyberrange-ast",
                        "rule_id": "CR-RULE-SECRET",
                        "title": "Hardcoded Application Secret Key",
                        "file": norm_path,
                        "line": idx,
                        "raw_severity": "HIGH",
                        "raw_confidence": "HIGH",
                        "message": "Hardcoded Flask secret_key allows attackers to forge signed session cookies.",
                        "cwe": "CWE-798",
                    })
                if "send_from_directory" not in line and re.search(r'open\(\s*os\.path\.join\(', line):
                    findings.append({
                        "scanner": "cyberrange-ast",
                        "rule_id": "CR-RULE-PATH",
                        "title": "Unvalidated File Path Join in open()",
                        "file": norm_path,
                        "line": idx,
                        "raw_severity": "HIGH",
                        "raw_confidence": "MEDIUM",
                        "message": "Direct os.path.join() without basename/path canonicalization risks Path Traversal.",
                        "cwe": "CWE-22",
                    })

    return findings, {"status": "Completed", "details": f"Analyzed {scanned} file(s) with CyberRange rules."}