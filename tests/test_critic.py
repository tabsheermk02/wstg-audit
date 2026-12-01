#!/usr/bin/env python3
"""
Unit Tests for Automated Invariant Critic (CRITIC_MODE)
Validates that the critic successfully hunts for mitigating controls across
all 5 defense vectors and properly refutes or confirms candidate findings.
"""

import json
import os
import shutil
import tempfile
import unittest

from scripts.run_critic import (
    evaluate_finding_with_critic,
    evaluate_vector_1_gateway,
    evaluate_vector_2_middlewares,
    evaluate_vector_3_dto_and_typing,
    evaluate_vector_4_data_layer,
    evaluate_vector_5_intraprocedural_invariants,
    run_critic_pipeline,
)
from scripts.validate_findings import validate_findings_file


class TestInvariantCritic(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.test_dir)

    def test_vector_1_gateway_unprotected(self):
        # Create an unprotected gateway container
        gw_dir = os.path.join(self.test_dir, "gateway")
        os.makedirs(gw_dir, exist_ok=True)
        container_file = os.path.join(gw_dir, "container.py")
        with open(container_file, "w") as f:
            f.write("""
routes = [
    RouteMapping("/api/auth", "identity-service", target_prefix="/auth")
]
""")
        finding = {
            "file": "services/auth/router.py",
            "trace": [{"kind": "entrypoint", "scope": "/api/auth/delete"}]
        }
        res = evaluate_vector_1_gateway(self.test_dir, finding)
        self.assertFalse(res.mitigating_control_found)
        self.assertIn("without enforcing perimeter-level auth", res.details)

    def test_vector_1_gateway_protected(self):
        # Create a protected gateway container
        gw_dir = os.path.join(self.test_dir, "gateway")
        os.makedirs(gw_dir, exist_ok=True)
        container_file = os.path.join(gw_dir, "container.py")
        with open(container_file, "w") as f:
            f.write("""
routes = [
    RouteMapping("/api/admin", "admin-service", guard=require_auth)
]
""")
        finding = {
            "file": "services/admin/router.py",
            "trace": [{"kind": "entrypoint", "scope": "/api/admin/users"}]
        }
        res = evaluate_vector_1_gateway(self.test_dir, finding)
        self.assertTrue(res.mitigating_control_found)
        self.assertIn("enforces perimeter authentication", res.details)

    def test_vector_2_global_middleware(self):
        app_file = os.path.join(self.test_dir, "app.py")
        with open(app_file, "w") as f:
            f.write("""
from fastapi import FastAPI
app = FastAPI()
app.add_middleware(AuthenticationMiddleware)
""")
        finding = {"file": "router.py"}
        res = evaluate_vector_2_middlewares(self.test_dir, finding)
        self.assertTrue(res.mitigating_control_found)
        self.assertIn("Global security middleware", res.details)

    def test_vector_3_handler_auth_guard(self):
        router_file = os.path.join(self.test_dir, "protected_router.py")
        with open(router_file, "w") as f:
            f.write("""
@router.post("/delete")
async def delete_user(user: dict = Depends(require_roles(["ADMIN"]))):
    pass
""")
        finding = {
            "file": "protected_router.py",
            "line": 3
        }
        res = evaluate_vector_3_dto_and_typing(self.test_dir, finding)
        self.assertTrue(res.mitigating_control_found)
        self.assertIn("explicit authentication dependency", res.details)

    def test_vector_4_parameterized_sql_sink(self):
        repo_file = os.path.join(self.test_dir, "user_repo.py")
        with open(repo_file, "w") as f:
            f.write("""
def get_user(email):
    query = text("SELECT * FROM users WHERE email = :email")
    return session.execute(query, {"email": email})
""")
        finding = {
            "wstg_code": "WSTG-INPV-05",
            "file": "user_repo.py",
            "line": 4,
            "trace": [{"kind": "sink", "file": "user_repo.py", "line": 4}]
        }
        res = evaluate_vector_4_data_layer(self.test_dir, finding)
        self.assertTrue(res.mitigating_control_found)
        self.assertIn("parameterized query", res.details)

    def test_vector_5_service_tenant_check(self):
        service_file = os.path.join(self.test_dir, "order_service.py")
        with open(service_file, "w") as f:
            f.write("""
def delete_order(user_id, order_id):
    order = db.get(order_id)
    if order.user_id != current_user.id:
        raise UnauthorizedException()
    db.delete(order)
""")
        finding = {
            "file": "order_service.py",
            "trace": [
                {"kind": "entrypoint", "file": "order_service.py", "line": 2},
                {"kind": "sink", "file": "order_service.py", "line": 6}
            ]
        }
        res = evaluate_vector_5_intraprocedural_invariants(self.test_dir, finding)
        self.assertTrue(res.mitigating_control_found)
        self.assertIn("enforces authorization check", res.details)

    def test_critic_refutation_end_to_end(self):
        # A finding that is refuted by code in the repo
        router_file = os.path.join(self.test_dir, "guarded_router.py")
        with open(router_file, "w") as f:
            f.write("""
@router.post("/items")
async def create_item(current_user=Depends(get_current_user)):
    return {"status": "ok"}
""")
        finding = {
            "wstg_code": "WSTG-ATHN-04",
            "title": "Bypass on Items Endpoint",
            "file": "guarded_router.py",
            "line": 3,
            "status": "confirmed",
            "trace": [
                {"kind": "entrypoint", "file": "guarded_router.py", "line": 3},
                {"kind": "sink", "file": "guarded_router.py", "line": 4}
            ]
        }
        eval_result = evaluate_finding_with_critic(self.test_dir, finding)
        self.assertEqual(eval_result["verdict"], "REFUTED")
        self.assertEqual(eval_result["disposition_decision"], "DOWNGRADE_TO_SUPPRESSED")
        self.assertGreaterEqual(eval_result["mitigations_discovered"], 1)

    def test_critic_confirmation_end_to_end(self):
        # A finding that has zero mitigations and survives all 5 vectors
        router_file = os.path.join(self.test_dir, "raw_router.py")
        with open(router_file, "w") as f:
            f.write("""
@router.post("/purge")
async def purge_data(target_id: str):
    db.delete_everything(target_id)
""")
        finding = {
            "wstg_code": "WSTG-ATHN-04",
            "title": "Unauthenticated Data Purge",
            "description": "Allows unauthenticated callers to purge database records.",
            "proof_of_concept": "POST /purge HTTP/1.1",
            "file": "raw_router.py",
            "line": 3,
            "status": "confirmed",
            "conditions": ["Route exposed publicly"],
            "trace": [
                {"kind": "entrypoint", "file": "raw_router.py", "line": 3},
                {"kind": "sink", "file": "raw_router.py", "line": 4}
            ]
        }
        eval_result = evaluate_finding_with_critic(self.test_dir, finding)
        self.assertEqual(eval_result["verdict"], "CONFIRMED")
        self.assertEqual(eval_result["disposition_decision"], "PROMOTE_TO_CONFIRMED")
        self.assertEqual(eval_result["mitigations_discovered"], 0)
        self.assertTrue(eval_result["seven_question_gate"]["passed"])

    def test_seven_question_gate_rejects_test_file(self):
        finding = {
            "wstg_code": "WSTG-ATHN-04",
            "title": "Unauthenticated Delete in Test Code",
            "description": "Delete route in test harness",
            "file": "tests/test_dummy.py",
            "proof_of_concept": "curl localhost",
            "line": 1,
            "status": "confirmed",
            "trace": [{"kind": "entrypoint"}, {"kind": "sink"}]
        }
        eval_result = evaluate_finding_with_critic(self.test_dir, finding)
        self.assertEqual(eval_result["verdict"], "REFUTED")
        self.assertIn("7-Question Exploitability Gate", eval_result["falsification_summary"])

    def test_exploit_chaining_ato_synthesis(self):
        from scripts.chain_exploits import evaluate_exploit_chains
        findings = [
            {
                "wstg_code": "WSTG-IDMT-04",
                "severity": "LOW",
                "title": "Account Enumeration Oracle",
                "file": "auth.py",
                "line": 10
            },
            {
                "wstg_code": "WSTG-CRYP-01",
                "severity": "HIGH",
                "title": "Predictable PRNG on Signup OTP",
                "file": "otp.py",
                "line": 20
            }
        ]
        chains = evaluate_exploit_chains(findings)
        self.assertGreaterEqual(len(chains), 1)
        ato_chain = [c for c in chains if c["chain_id"] == "CHAIN-ATO-01"]
        self.assertTrue(len(ato_chain) > 0)
        self.assertEqual(ato_chain[0]["compound_severity"], "CRITICAL")
        self.assertEqual(len(ato_chain[0]["contributing_findings"]), 2)

    def test_diff_ledger_tracking(self):
        from scripts.diff_ledger import build_coverage_ledger
        prior_findings_path = os.path.join(self.test_dir, "prior_findings.json")
        with open(prior_findings_path, "w") as f:
            json.dump({
                "findings": [
                    {"wstg_code": "WSTG-ATHN-04", "title": "Untouched Bug", "file": "untouched.py"},
                    {"wstg_code": "WSTG-CRYP-01", "title": "Modified Bug", "file": "modified.py"}
                ]
            }, f)

        ledger_out = os.path.join(self.test_dir, "coverage_ledger.json")
        # In a non-git dir, all files are treated as carried forward
        ledger = build_coverage_ledger(
            repo_dir=self.test_dir,
            base_ref="HEAD~1",
            prior_findings_path=prior_findings_path,
            output_ledger_path=ledger_out
        )
        self.assertTrue(os.path.exists(ledger_out))
        self.assertEqual(ledger["carried_forward_count"], 2)

    def test_critic_pipeline_apply_verdicts_sync(self):
        # Create a router file with an auth guard
        router_file = os.path.join(self.test_dir, "guarded_test.py")
        with open(router_file, "w") as f:
            f.write("""
@router.post("/items")
async def create_item(current_user=Depends(get_current_user)):
    return {"status": "ok"}
""")
        # Create findings file with a candidate finding
        findings_path = os.path.join(self.test_dir, "test_findings.json")
        findings_data = {
            "findings": [
                {
                    "wstg_code": "WSTG-ATHN-04",
                    "title": "Bypass on Items Endpoint",
                    "file": "guarded_test.py",
                    "line": 3,
                    "status": "confirmed",
                    "trace": [
                        {"kind": "entrypoint", "file": "guarded_test.py", "line": 3},
                        {"kind": "sink", "file": "guarded_test.py", "line": 4}
                    ]
                }
            ]
        }
        with open(findings_path, "w") as f:
            json.dump(findings_data, f)

        # Run pipeline with apply_verdicts=True
        run_critic_pipeline(
            repo_dir=self.test_dir,
            findings_file=findings_path,
            apply_verdicts=True
        )

        # Verify that finding status on disk was synchronized to "suppressed"
        with open(findings_path, "r") as f:
            updated = json.load(f)

        f_updated = updated["findings"][0]
        self.assertEqual(f_updated["status"], "suppressed")
        self.assertIn("suppression_reason", f_updated)
        self.assertIn("critic_falsification", f_updated)
        self.assertEqual(f_updated["critic_falsification"]["verdict"], "REFUTED")

    def test_critic_does_not_suppress_bola_with_auth_guard(self):
        # An endpoint WITH Depends(require_roles(["TEACHER"])) is authenticated,
        # but that does NOT mitigate a BOLA / IDOR (WSTG-ATHZ-02) finding!
        router_file = os.path.join(self.test_dir, "profile_router.py")
        with open(router_file, "w") as f:
            f.write("""
@router.get("/profile/{user_id}")
async def get_profile(user_id: str, current_user=Depends(require_roles(["TEACHER"]))):
    return db.load_profile(user_id)
""")
        finding = {
            "wstg_code": "WSTG-ATHZ-02",
            "severity": "HIGH",
            "title": "BOLA / IDOR on Student Profile",
            "description": "Any authenticated teacher can read any student profile across rosters.",
            "root_cause": "Route checks role TEACHER but lacks classroom roster ownership check.",
            "intended_behavior": "Teacher can only read profiles of students in their roster.",
            "remediation": "Verify teacher-student roster mapping before returning profile.",
            "proof_of_concept": "GET /profile/student-999 HTTP/1.1",
            "file": "profile_router.py",
            "line": 3,
            "status": "confirmed",
            "conditions": ["Authenticated teacher token"],
            "trace": [
                {"kind": "entrypoint", "file": "profile_router.py", "line": 3, "scope": "get_profile", "description": "GET /profile/{user_id}"},
                {"kind": "sink", "file": "profile_router.py", "line": 4, "scope": "db.load_profile", "description": "Loads arbitrary user_id"}
            ]
        }
        eval_result = evaluate_finding_with_critic(self.test_dir, finding)
        self.assertEqual(eval_result["verdict"], "CONFIRMED")
        self.assertEqual(eval_result["disposition_decision"], "PROMOTE_TO_CONFIRMED")
        self.assertEqual(len(eval_result["seven_question_gate"]["gate_checks"]), 7)

    def test_validate_findings_catches_refuted_status_and_bad_trace_line(self):
        target_file = os.path.join(self.test_dir, "app.py")
        with open(target_file, "w") as f:
            f.write("def handler():\n    pass\n")

        bad_findings = os.path.join(self.test_dir, "bad.json")
        with open(bad_findings, "w") as f:
            json.dump({
                "findings": [
                    {
                        "wstg_code": "WSTG-ATHN-04",
                        "severity": "HIGH",
                        "status": "confirmed",
                        "title": "Unauth endpoint",
                        "description": "Missing auth check",
                        "root_cause": "No guard",
                        "intended_behavior": "Require auth",
                        "remediation": "Add guard",
                        "regression_test": "test_401()",
                        "file": "app.py",
                        "line": 1,
                        "trace": [
                            {"kind": "entrypoint", "file": "app.py", "line": 1, "scope": "handler", "description": "Entry"},
                            {"kind": "sink", "file": "app.py", "line": 999, "scope": "handler", "description": "Out of bounds line"}
                        ],
                        "critic_falsification": {"verdict": "REFUTED"}
                    }
                ]
            }, f)

        is_valid, errors, _ = validate_findings_file(bad_findings, repo_dir=self.test_dir, require_critic=True)
        self.assertFalse(is_valid)
        self.assertTrue(any("exceeds file length" in e for e in errors))
        self.assertTrue(any("REFUTED" in e for e in errors))

    def test_vector_3_does_not_leak_from_neighboring_function(self):
        router_file = os.path.join(self.test_dir, "mixed_router.py")
        with open(router_file, "w") as f:
            f.write("""
@router.get("/protected")
def protected_ep(auth=Depends(require_roles(["ADMIN"]))):
    return {"ok": True}

@router.get("/unprotected")
def unprotected_ep():
    return {"leak": True}

@router.delete("/also_protected")
def also_protected_ep(auth=Depends(require_roles(["ADMIN"]))):
    return {"ok": True}
""")
        finding = {"wstg_code": "WSTG-ATHN-04", "file": "mixed_router.py", "line": 6}
        res = evaluate_vector_3_dto_and_typing(self.test_dir, finding)
        self.assertFalse(res.mitigating_control_found)


if __name__ == "__main__":
    unittest.main()
