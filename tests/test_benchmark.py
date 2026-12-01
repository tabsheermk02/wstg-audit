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


if __name__ == "__main__":
    unittest.main()
