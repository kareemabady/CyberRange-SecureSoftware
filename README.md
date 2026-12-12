# CyberRange — Product Security Review & Remediation

Comprehensive security assessment, remediation, regression test suite, CI/CD pipelines, and AI-assisted Pull Request security review agent for the **CyberRange** CTF web application.

## Setup & Local Execution

1. **Create and activate a virtual environment:**
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # Linux/macOS:
   source .venv/bin/activate
   ```
2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   pip install pytest bandit pip-audit
   ```
3. **Run the application locally:**
   ```bash
   python app.py
   ```
4. **Run the automated security regression test suite (23 tests):**
   ```bash
   pytest -v
   ```

## Remediated Vulnerabilities Summary

| ID | Vulnerability | Affected Route / Component | STRIDE Category | Severity |
| :--- | :--- | :--- | :--- | :--- |
| **CR-001** | SQL Injection in Challenge Search | `/challenges` (`challenges()`) | Tampering / Info Disclosure / EoP | Critical |
| **CR-002** | Horizontal/Vertical Privilege Escalation | `/admin`, `/challenges/new`, `/profile` | Elevation of Privilege | Critical |
| **CR-003** | Stored Cross-Site Scripting (XSS) | `templates/challenge_detail.html` | Spoofing / Elevation of Privilege | High |
| **CR-004** | Sensitive Data Exposure (`flag_hash` & Unpublished Challenges) | `/api/challenge/<cid>` (`api_challenge()`) | Information Disclosure | High |
| **CR-005** | Race Condition / Duplicate Flag Points Award | `/challenge/<cid>/submit` (`submit_flag()`) | Tampering / Elevation of Privilege | High |
| **CR-006** | Missing Brute-Force Rate Limiting on Login | `/login` (`login()`) | Spoofing / Denial of Service | Medium |
| **CR-007** | Path Traversal & Arbitrary File Upload | `/download/<filename>`, `/challenges/new` | Information Disclosure / Tampering | High |
| **CR-008** | Hardcoded Secret Key & Weak Session Cookie Flags | `app.py` (`app.secret_key`, cookie config) | Spoofing / Elevation of Privilege | High |

## AI-Assisted PR Security Review Agent (`security_agent/`)

The repository includes an advisory, read-only security review agent triggered automatically on every Pull Request via `.github/workflows/security-review.yml`.

- **Manual Execution:**
  ```bash
  python -m security_agent.agent --base origin/main --head HEAD --output-dir security_reports
  ```
- **How Reviewers Use the Results:**
  1. Open the Pull Request **Checks / Summary** tab or download the `security-review-reports` artifact (`security_review.md` and `security_review.json`).
  2. Inspect **Actionable Findings** flagged within modified PR lines along with STRIDE mapping, code context, and confidence scores.
  3. Validate each finding manually before approving the PR; confirmed false positives can be documented with justification in `security_agent/false_positives.json`.
- **Limitations:**
  - Static analysis (`bandit`, `cyberrange-ast`) cannot detect multi-step business logic flaws or runtime race conditions without dynamic testing.
  - External scanners such as `semgrep` require installation in the runner environment; when unavailable, the agent logs the skipped coverage explicitly without blocking review.
  - The agent is strictly advisory and never modifies, commits, or merges code automatically.