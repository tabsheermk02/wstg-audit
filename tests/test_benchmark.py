#!/usr/bin/env python3
"""
Reproducible Precision & Recall Benchmark Suite for wstg-audit.
Tests surface discovery + critic falsification against a mixed corpus of
intentionally vulnerable endpoints and properly defended reference endpoints.
"""

import os
import shutil
import tempfile
import unittest

from scripts.map_surface import scan_codebase
from scripts.run_critic import evaluate_finding_with_critic


class TestSecurityBenchmark(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.test_dir)

    def test_benchmark_vulnerable_vs_secure_corpus(self):
        # 1. Vulnerable endpoints (True Positives expected)
        vuln_router = os.path.join(self.test_dir, "vuln_router.py")
        with open(vuln_router, "w", encoding="utf-8") as f:
            f.write("""
@router.delete("/users/{user_id}")
async def unauth_delete_user(user_id: str):
    db.delete(user_id)

@router.get("/records/{student_id}")
async def read_student_bola(student_id: str, current_user=Depends(get_current_user)):
    return db.fetch(student_id)

@router.get("/search")
async def sqli_search(q: str, current_user=Depends(get_current_user)):
    return cursor.execute(f"SELECT * FROM items WHERE name = '{q}'")

@router.websocket("/ws/live")
async def ws_query_token(websocket: WebSocket):
    token = websocket.query_params.get("token")
    await websocket.accept()
""")

        # 2. Secure endpoints (True Negatives expected)
        safe_router = os.path.join(self.test_dir, "safe_router.py")
        with open(safe_router, "w", encoding="utf-8") as f:
            f.write("""
@router.get("/me/profile")
async def get_own_profile(current_user=Depends(get_current_user)):
    return db.fetch_by_owner(current_user["user_id"])

@router.get("/safe-search")
async def safe_sqli_search(q: str, current_user=Depends(get_current_user)):
    return session.execute(text("SELECT * FROM items WHERE name = :q"), {"q": q})
""")

        surface = scan_codebase(self.test_dir)

        # Recall check: all 3 vulnerable HTTP routes + 1 WS query-token route flagged
        flagged_funcs = {r["function"] for r in surface["flagged_threats"]}
        self.assertIn("unauth_delete_user", flagged_funcs)
        self.assertIn("read_student_bola", flagged_funcs)
        self.assertIn("sqli_search", flagged_funcs)

        ws_threats = [e["threat"] for e in surface["non_rest_entrypoints"]]
        self.assertTrue(any("CWE-598" in t for t in ws_threats))

        # Precision check: secure endpoints should NOT be flagged
        self.assertNotIn("get_own_profile", flagged_funcs)
        self.assertNotIn("safe_sqli_search", flagged_funcs)

        # Critic check: parameterized query candidate on safe_router must be REFUTED
        fp_candidate = {
            "wstg_code": "WSTG-INPV-05",
            "severity": "HIGH",
            "title": "SQL Injection on safe-search",
            "description": "Tests whether critic refutes parameterized SQL.",
            "root_cause": "Parameter passed to execute.",
            "intended_behavior": "Use parameterized query.",
            "remediation": "Already parameterized.",
            "proof_of_concept": "GET /safe-search?q='",
            "file": "safe_router.py",
            "line": 7,
            "status": "confirmed",
            "conditions": ["Authenticated user"],
            "trace": [
                {"kind": "entrypoint", "file": "safe_router.py", "line": 7, "scope": "safe_sqli_search", "description": "Entry"},
                {"kind": "sink", "file": "safe_router.py", "line": 8, "scope": "session.execute", "description": "Parameterized sink"}
            ]
        }
        critic_res = evaluate_finding_with_critic(self.test_dir, fp_candidate)
        self.assertEqual(critic_res["verdict"], "REFUTED")

    def test_discover_applicability_across_archetypes(self):
        from scripts.discover import discover_repository

        # 1. React Frontend Library -> backend auth/session must be NOT_APPLICABLE
        react_dir = os.path.join(self.test_dir, "react_lib")
        os.makedirs(react_dir)
        with open(os.path.join(react_dir, "package.json"), "w") as f:
            f.write('{"name": "ui-kit", "dependencies": {"react": "^18.0.0"}}')
        with open(os.path.join(react_dir, "Card.tsx"), "w") as f:
            f.write('export function Card({html}) { return <div dangerouslySetInnerHTML={{__html: html}} />; }')

        prof_react = discover_repository(react_dir)
        self.assertIn("frontend-spa", prof_react["repo_types"])
        self.assertEqual(prof_react["applicability"]["WSTG-ATHN"]["status"], "NOT_APPLICABLE")
        self.assertEqual(prof_react["applicability"]["WSTG-SESS"]["status"], "NOT_APPLICABLE")
        self.assertEqual(prof_react["applicability"]["FRONTEND-DOM"]["status"], "APPLICABLE")
        self.assertIn("modules/frontend/SKILL.md", prof_react["recommended_modules"])

        # 2. Go CLI tool -> WSTG-ATHN NOT_APPLICABLE, WSTG-INPV APPLICABLE
        cli_dir = os.path.join(self.test_dir, "go_cli")
        os.makedirs(cli_dir)
        with open(os.path.join(cli_dir, "go.mod"), "w") as f:
            f.write("module example.com/mycli\nrequire github.com/spf13/cobra v1.8.0\n")
        prof_cli = discover_repository(cli_dir)
        self.assertIn("cli-tool", prof_cli["repo_types"])
        self.assertEqual(prof_cli["applicability"]["WSTG-ATHN"]["status"], "NOT_APPLICABLE")
        self.assertEqual(prof_cli["applicability"]["WSTG-INPV"]["status"], "APPLICABLE")

        # 3. Terraform + K8s Infra -> iac-infra
        infra_dir = os.path.join(self.test_dir, "infra_repo")
        os.makedirs(infra_dir)
        with open(os.path.join(infra_dir, "main.tf"), "w") as f:
            f.write('resource "aws_s3_bucket" "b" { acl = "public-read" }\n')
        prof_infra = discover_repository(infra_dir)
        self.assertIn("iac-infra", prof_infra["repo_types"])
        self.assertEqual(prof_infra["applicability"]["INFRA-IAC"]["status"], "APPLICABLE")

    def test_frontend_xss_and_infra_scanners(self):
        with open(os.path.join(self.test_dir, "Widget.tsx"), "w") as f:
            f.write('export const W = ({x}) => <div dangerouslySetInnerHTML={{__html: x}} />;\n')
        with open(os.path.join(self.test_dir, "SafeWidget.tsx"), "w") as f:
            f.write('import DOMPurify from "dompurify";\nexport const S = ({x}) => <div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(x)}} />;\n')
        with open(os.path.join(self.test_dir, "Dockerfile"), "w") as f:
            f.write("FROM python:3.11\nUSER root\n")
        with open(os.path.join(self.test_dir, "deploy.yaml"), "w") as f:
            f.write("apiVersion: apps/v1\nkind: Deployment\nspec:\n  containers:\n    - securityContext:\n        privileged: true\n")
        with open(os.path.join(self.test_dir, "net.tf"), "w") as f:
            f.write('cidr_blocks = ["0.0.0.0/0"]\n')

        res = scan_codebase(self.test_dir)
        self.assertEqual(res["total_frontend_vulnerabilities"], 1)
        self.assertIn("Widget.tsx", res["frontend_vulnerabilities"][0]["file"])
        self.assertGreaterEqual(res["total_infra_vulnerabilities"], 3)

    def test_six_state_ledger_and_sarif_export(self):
        import json
        from scripts.generate_report import generate_report, generate_sarif_report

        findings_path = os.path.join(self.test_dir, "findings.json")
        profile_path = os.path.join(self.test_dir, "repo_profile.json")
        report_path = os.path.join(self.test_dir, "REPORT.md")
        sarif_path = os.path.join(self.test_dir, "results.sarif")

        with open(profile_path, "w") as f:
            json.dump({"applicability": {"WSTG-CLNT": {"status": "NOT_APPLICABLE"}}}, f)
        with open(findings_path, "w") as f:
            json.dump({
                "audited_domains": ["WSTG-CRYP"],
                "tested_checks": ["WSTG-ATHZ-01"],
                "blocked_domains": ["WSTG-CONF"],
                "findings": [{
                    "wstg_code": "WSTG-ATHN-04",
                    "severity": "CRITICAL",
                    "status": "confirmed",
                    "title": "Unauth Delete",
                    "description": "Missing auth",
                    "root_cause": "No guard",
                    "intended_behavior": "Require auth",
                    "file": "app.py",
                    "line": 10,
                    "remediation": "Add guard"
                }]
            }, f)

        generate_report(findings_file=findings_path, output_md=report_path, profile_file=profile_path)
        with open(report_path, "r", encoding="utf-8") as f:
            md = f.read()

        self.assertIn("🔴 FAIL (1)", md)
        self.assertIn("🟢 PASS (0 DEFECTS)", md)
        self.assertIn("🟡 PARTIAL", md)
        self.assertIn("➖ NOT_APPLICABLE", md)
        self.assertIn("⛔ BLOCKED", md)
        self.assertIn("⚪ NOT_TESTED", md)
        self.assertIn("Penetration Testing Handoff & Assessment Limitations", md)
        self.assertIn("qualified security professionals", md)

        generate_sarif_report(findings_file=findings_path, output_sarif=sarif_path)
        with open(sarif_path, "r", encoding="utf-8") as f:
            sarif = json.load(f)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "WSTG-ATHN-04")

    def test_coverage_accounting_tracks_unsupported_languages(self):
        with open(os.path.join(self.test_dir, "main.py"), "w") as f:
            f.write("print('ok')\n")
        with open(os.path.join(self.test_dir, "engine.rs"), "w") as f:
            f.write("fn main() {}\n")
        with open(os.path.join(self.test_dir, "legacy.php"), "w") as f:
            f.write("<?php echo 'hi'; ?>\n")

        res = scan_codebase(self.test_dir)
        cov = res["coverage_accounting"]
        self.assertEqual(cov["files_statically_analyzed"], 1)
        self.assertEqual(cov["unsupported_language_files"], 2)
        self.assertEqual(cov["unsupported_extensions"], {".rs": 1, ".php": 1})


if __name__ == "__main__":
    unittest.main()
