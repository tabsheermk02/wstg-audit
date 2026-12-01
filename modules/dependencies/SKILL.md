# Module: Supply Chain & Dependency Auditing (`SUPPLY-CHAIN`)

Load this module when `repo_profile.json` marks `SUPPLY-CHAIN` as `APPLICABLE`.

## Orchestration Strategy (Zero Reinvention)
Do not manually guess CVEs from lockfiles. Check `available_scanners` in `.wstg-audit/repo_profile.json` and run installed ecosystem scanners in read-only mode:
- **Python:** `pip-audit -f json` (if `pip_audit` is true)
- **Node/TS:** `npm audit --json` (if `npm` is true and `package-lock.json` exists)
- **Go:** `govulncheck ./...` (if `govulncheck` is true)
- **Containers/Universal:** `trivy fs --format json .` (if `trivy` is true)
- **Secrets:** `gitleaks detect --no-git -f json` (if `gitleaks` is true)

If no SCA scanner is installed, record `SUPPLY-CHAIN` as `BLOCKED` (with reason `"No SCA CLI installed locally"`) in the coverage ledger rather than claiming `PASS`.
