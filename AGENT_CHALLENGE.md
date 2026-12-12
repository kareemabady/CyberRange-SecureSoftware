# CyberRange — Security Review Agent (Completed Implementation)

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It assists human reviewers in identifying, validating, and prioritizing security issues without replacing human judgment or automatically modifying code.

## Architecture & Implementation (`security_agent/`)

1. **PR-Change Awareness (`analyzer.py`):** Runs `git diff -U0 <base> <head>` to scope findings strictly to files and modified line windows in the Pull Request.
2. **Multi-Scanner Integration & Graceful Failure Handling (`scanners.py`):**
   - **Bandit:** Static AST analysis for Python code.
   - **pip-audit:** Dependency vulnerability scanning against `requirements.txt`.
   - **Semgrep:** Multi-language static analysis (degrades gracefully if unavailable and logs coverage status in the report).
   - **CyberRange Contextual AST Scanner:** Custom rules detecting Jinja2 `| safe`, SQL f-string interpolation, hardcoded Flask secrets, and unvalidated path joins.
3. **Normalization & Finding Correlation (`analyzer.py`):** Normalizes heterogeneous scanner outputs into a unified schema, deduplicates overlapping alerts on the same file/line neighborhood, and elevates confidence when multiple scanners agree.
4. **Contextual Validation & False-Positive Registry (`false_positives.json`):** Evaluates surrounding source lines and matches against a human-approved, scoped false-positive registry (`security_agent/false_positives.json`).
5. **STRIDE Mapping & Reporting (`reporter.py`):** Maps validated findings to STRIDE categories with rationale, severity, confidence, potential impact, remediation, and `Pending Human Review` status, generating both `security_reports/security_review.md` and `security_reports/security_review.json`.
6. **GitHub Actions Integration (`.github/workflows/security-review.yml`):** Executes on `pull_request` events targeting `main`, posts the Markdown review to `$GITHUB_STEP_SUMMARY`, and uploads `security_reports/` as an artifact (`security-review-reports`) while enforcing human review and approval before merge.

## Local Execution

```bash
pip install bandit pip-audit
python -m security_agent.agent --base origin/main --head HEAD --output-dir security_reports