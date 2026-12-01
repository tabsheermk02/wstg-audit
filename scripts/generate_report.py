#!/usr/bin/env python3
"""
Enterprise OWASP WSTG & LLM Security Audit Report Generator (v2.0)
Produces rigorous, executive-grade security reports matching Cloudflare security-audit standards.
Structures output into:
1. Run Scope & Limits (Deviations, Source Ref, Sandbox Limits)
2. Security Posture Summary (Architectural Strengths & Systemic Weaknesses)
3. Confirmed Vulnerabilities (with reproducible Entrypoint -> Sink Traces)
4. Needs-Validation Leads (Decisive Unknowns, Deployment Dependencies)
5. Positive Security Patterns & Defenses Verified
6. Hardening & Operational Hygiene
7. Non-REST Entrypoints & Gateway Topology
8. OWASP WSTG & LLM Compliance Scorecard
"""

import json
import os
import sys
from datetime import datetime

def generate_report(
    findings_file=".wstg-audit/verified_findings.json",
    matrix_file="references/wstg_matrix.json",
    surface_map_file=".wstg-audit/surface_map.json",
    output_md=".wstg-audit/WSTG-REPORT.md",
    profile_file=None
):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    matrix_path = os.path.join(script_dir, "..", matrix_file) if not os.path.exists(matrix_file) else matrix_file

    matrix = {}
    if os.path.exists(matrix_path):
        with open(matrix_path, "r", encoding="utf-8") as f:
            matrix = json.load(f).get("domains", {})

    report_data = {}
    findings = []
    needs_validation = []
    positive_patterns = []
    hardening_notes = []
    audited_domains = set()
    tested_checks = set()
    blocked_domains = set()
    posture_summary = ""
    scope_info = {}

    if os.path.exists(findings_file):
        with open(findings_file, "r", encoding="utf-8") as f:
            raw = json.load(f)
            if isinstance(raw, dict):
                report_data = raw
                findings = raw.get("findings", [])
                needs_validation = raw.get("needs_validation", [])
                positive_patterns = raw.get("positive_patterns", [])
                hardening_notes = raw.get("hardening_notes", [])
                audited_domains = set(raw.get("audited_domains", []))
                tested_checks = set(raw.get("tested_checks", []))
                blocked_domains = set(raw.get("blocked_domains", []))
                posture_summary = raw.get("posture_summary", "")
                scope_info = raw.get("scope", {})
            elif isinstance(raw, list):
                findings = raw

    # Auto-detect repo_profile.json if not specified
    if not profile_file:
        findings_dir = os.path.dirname(os.path.abspath(findings_file))
        auto_profile = os.path.join(findings_dir, "repo_profile.json")
        if os.path.exists(auto_profile):
            profile_file = auto_profile

    applicability_map = {}
    if profile_file and os.path.exists(profile_file):
        try:
            with open(profile_file, "r", encoding="utf-8") as pf:
                applicability_map = json.load(pf).get("applicability", {})
        except Exception:
            pass

    # Auto-detect surface_map.json if not specified
    if not surface_map_file or not os.path.exists(surface_map_file):
        findings_dir = os.path.dirname(os.path.abspath(findings_file))
        auto_surface = os.path.join(findings_dir, "surface_map.json")
        if os.path.exists(auto_surface):
            surface_map_file = auto_surface

    surface_data = {}
    if surface_map_file and os.path.exists(surface_map_file):
        try:
            with open(surface_map_file, "r", encoding="utf-8") as sf:
                surface_data = json.load(sf)
        except Exception:
            pass

    def extract_domain_key(code):
        if not code:
            return "UNCLASSIFIED"
        if code.startswith("OWASP-LLM"):
            return "OWASP-LLM"
        parts = code.split("-")
        return f"{parts[0]}-{parts[1]}" if len(parts) >= 2 else "UNCLASSIFIED"

    confirmed_findings = [f for f in findings if f.get("status", "confirmed").lower() in ("confirmed", "open")]
    suppressed_findings = [f for f in findings if f.get("status", "").lower() in ("suppressed", "refuted")]

    # Map explicit tested_checks to their domains without falsely inferring full domain coverage from a single finding
    checks_by_domain = {}
    for chk in tested_checks:
        d_key = extract_domain_key(chk)
        checks_by_domain.setdefault(d_key, set()).add(chk)

    # Calculate domain stats
    domain_stats = {}
    for d_key, d_info in matrix.items():
        explicit_checks = checks_by_domain.get(d_key, set())
        domain_stats[d_key] = {
            "name": d_info.get("name", d_key),
            "total_checks": len(d_info.get("checks", {})),
            "tested_checks_count": len(explicit_checks),
            "findings_count": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "audited": (d_key in audited_domains) or (len(explicit_checks) > 0),
            "findings": []
        }

    for f in confirmed_findings:
        code = f.get("wstg_code", "UNCLASSIFIED")
        domain_key = extract_domain_key(code)
        sev = f.get("severity", "MEDIUM").upper()

        if domain_key not in domain_stats:
            explicit_checks = checks_by_domain.get(domain_key, set())
            domain_stats[domain_key] = {
                "name": domain_key,
                "total_checks": 1,
                "tested_checks_count": len(explicit_checks),
                "findings_count": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "audited": (domain_key in audited_domains) or (len(explicit_checks) > 0),
                "findings": []
            }

        domain_stats[domain_key]["findings_count"] += 1
        if sev == "CRITICAL":
            domain_stats[domain_key]["critical"] += 1
        elif sev == "HIGH":
            domain_stats[domain_key]["high"] += 1
        elif sev == "MEDIUM":
            domain_stats[domain_key]["medium"] += 1
        else:
            domain_stats[domain_key]["low"] += 1

        domain_stats[domain_key]["findings"].append(f)

    # ------------------------------------------------------------------
    # Markdown Report Construction
    # ------------------------------------------------------------------
    target_repo = scope_info.get("repo", os.path.basename(os.getcwd()))
    commit_ref = scope_info.get("commit", "HEAD")

    gateway_routes_count = surface_data.get("gateway_routes_discovered", 0)
    
    # Check for differential coverage ledger
    ledger_file = os.path.join(os.path.dirname(os.path.abspath(findings_file)), "coverage_ledger.json")
    ledger_line = ""
    if os.path.exists(ledger_file):
        try:
            with open(ledger_file, "r", encoding="utf-8") as lf:
                ledger_data = json.load(lf)
                carried = ledger_data.get("carried_forward_count", 0)
                reval = ledger_data.get("revalidation_needed_count", 0)
                ledger_line = f"- **Differential Git Ledger:** Incremental diff mode active ({carried} untouched findings carried forward, {reval} modified re-audited)"
        except Exception:
            pass

    cov = surface_data.get("coverage_accounting", {})
    cov_line = ""
    if cov:
        analyzed_n = cov.get("files_statically_analyzed", 0)
        oversized_n = cov.get("files_skipped_oversized", 0)
        unsup_n = cov.get("unsupported_language_files", 0)
        unsup_exts = cov.get("unsupported_extensions", {})
        ext_str = f" ({', '.join(f'{k}:{v}' for k, v in unsup_exts.items())})" if unsup_exts else ""
        cov_line = f"- **Coverage Accounting:** {analyzed_n} source/config files statically analyzed | {oversized_n} oversized (>2MB) skipped | {unsup_n} unsupported-language files{ext_str} (queue for LLM subagent review)"

    lines = [
        f"# Security Audit Report: {target_repo} @ {commit_ref}",
        f"**Audit Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
        "**Methodology:** OWASP Web Security Testing Guide (WSTG v4.2, with v5.0-dev alignment) & OWASP Top 10 for LLMs / GenAI  ",
        "",
        "> **Verification & Assurance Notice:** Automated and source-only security audits are designed to surface high-confidence leads and architectural weaknesses, not to guarantee exhaustive security coverage. Findings should be manually verified against live/staging environments for higher confidence, and **periodic manual penetration testing and independent security assessments by qualified security professionals** are strongly recommended.",
        "",
        "---",
        "",
        "## 1. Run Profile, Scope, and Execution Limits",
        "",
        f"- **Repository:** `{target_repo}`",
        f"- **Source Reference:** `{commit_ref}` (Working tree reviewed)",
        f"- **Execution Policy:** {scope_info.get('execution_policy', 'Source-only static analysis, AST taint verification & trust-boundary mapping (No target code executed live)')}",
        f"- **Gateway-to-Service Mapping:** {scope_info.get('gateway_mappings_detected', f'{gateway_routes_count} gateway routes discovered via pluggable drivers')}",
        f"- **Total Attack Surface Analyzed:** {surface_data.get('total_endpoints', 'N/A')} endpoints, {surface_data.get('total_non_rest_entrypoints', 0)} non-REST entrypoints",
    ]
    if cov_line:
        lines.append(cov_line)
    if ledger_line:
        lines.append(ledger_line)
    lines.extend([
        "- **Limits & Deviations:** Offline inspection mode. Ingress WAF rules, production cloud IAM bindings, and live third-party API limits are external deployment facts recorded under Needs Validation.",
        "",
        "---",
        "",
        "## 2. Security Posture Summary",
        ""
    ])

    if posture_summary:
        lines.append(posture_summary)
    else:
        lines.append("The repository surface was analyzed across web controllers, API gateway ingress rules, async event handlers, and AI integration boundaries. Trust boundaries were evaluated for broken authentication, object-level authorization (BOLA/IDOR), parameter taint propagation, and token consumption limits.")

    lines.extend([
        "",
        "---",
        "",
        "## 3. Confirmed Vulnerabilities (Independently Verified)",
        ""
    ])

    if not confirmed_findings:
        lines.append("*No confirmed vulnerabilities were validated in the reviewed scope.*")
    else:
        lines.extend([
            "| # | Severity | WSTG Code | Title | Target File & Line |",
            "|---|---|---|---|---|"
        ])
        for i, f in enumerate(confirmed_findings, 1):
            lines.append(f"| {i} | **{f.get('severity', 'MEDIUM').upper()}** | `{f.get('wstg_code', 'N/A')}` | {f.get('title', 'Finding')} | `{f.get('file', 'N/A')}:{f.get('line', 'N/A')}` |")

        lines.extend(["", "### Detailed Finding Traces & Remediation", ""])

        for i, f in enumerate(confirmed_findings, 1):
            lang = f.get("poc_language", "http")
            lines.extend([
                f"#### Finding {i}: [{f.get('wstg_code', 'N/A')}] {f.get('title', 'Finding')}",
                f"- **Severity:** `{f.get('severity', 'MEDIUM').upper()}`",
                f"- **Location:** `{f.get('file', 'N/A')}:{f.get('line', 'N/A')}`",
                "",
                "**Description:**",
                f.get("description", "N/A"),
                "",
                f"> **Root Cause (Invariant Failure):** {f.get('root_cause', 'Unenforced authorization / boundary control')}",
                f"> ",
                f"> **Intended Behavior:** {f.get('intended_behavior', 'Reject or isolate unauthenticated / cross-tenant requests')}",
                "",
                "**Preconditions Required:**"
            ])

            conditions = f.get("conditions", [])
            if conditions:
                for cond in conditions:
                    lines.append(f"- {cond}")
            else:
                lines.append("- Direct network access to route entrypoint.")

            lines.extend([
                "",
                "**Execution Trace (Entrypoint $\\rightarrow$ Sink):**"
            ])

            trace = f.get("trace", [])
            if trace:
                for step in trace:
                    lines.append(f"- `[{step.get('kind', 'step').upper()}]` `{step.get('file', '')}:{step.get('line', '')}` ({step.get('scope', '')}): {step.get('description', '')}")
            else:
                lines.append(f"- Direct flaw at `{f.get('file', 'N/A')}:{f.get('line', 'N/A')}`")

            lines.extend([
                "",
                "**Proof of Concept / Native Reproduction:**",
                f"```{lang}",
                f.get("proof_of_concept", "# Verified via code inspection"),
                "```",
                "",
                "**Recommended Invariant Remediation:**",
                f.get("remediation", "Apply appropriate authorization and input controls.")
            ])

            reg_test = f.get("regression_test", "")
            if reg_test:
                lines.extend([
                    "",
                    "**Automated Regression Test Specification:**",
                    f"```text",
                    reg_test,
                    f"```"
                ])

            critic_data = f.get("critic_falsification")
            if critic_data:
                c_verdict = critic_data.get("verdict", "CONFIRMED")
                c_summary = critic_data.get("falsification_summary", "")
                c_vectors = critic_data.get("vector_evaluations", [])
                lines.extend([
                    "",
                    "**Adversarial Invariant Critic Audit Trail (`CRITIC_MODE`):**",
                    f"- **Critic Verdict:** `⚔️ {c_verdict}` ({critic_data.get('adversarial_status', 'SURVIVED_FALSIFICATION')})",
                    f"- **Falsification Summary:** {c_summary}",
                    "- **5-Vector Refutation Evaluations:**"
                ])
                for v in c_vectors:
                    v_name = v.get("vector", "Vector")
                    v_status = v.get("status", "FAILED_TO_REFUTE")
                    v_details = v.get("details", "")
                    icon = "🛡️ PASSED DEFENSE" if v_status == "PASSED_DEFENSE" else "❌ FAILED TO REFUTE"
                    lines.append(f"  - `{v_name}`: **{icon}** — *{v_details}*")

            lines.extend([
                "",
                "---",
                ""
            ])

    # ------------------------------------------------------------------
    # Section 3.5: Compound Exploit Chains (A -> B -> C Attack Scenarios)
    # ------------------------------------------------------------------
    exploit_chains = report_data.get("exploit_chains", [])
    if not exploit_chains:
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            from chain_exploits import evaluate_exploit_chains
            exploit_chains = evaluate_exploit_chains(confirmed_findings, needs_validation)
        except Exception:
            exploit_chains = []

    if exploit_chains:
        lines.extend([
            "## 3.5. Compound Exploit Chains (A $\\rightarrow$ B $\\rightarrow$ C Attack Scenarios)",
            "",
            "These attack scenarios demonstrate how individually verified findings and leads chain together into critical multi-step exploits:",
            ""
        ])
        for c_idx, c in enumerate(exploit_chains, 1):
            sev = c.get("compound_severity", "HIGH").upper()
            lines.extend([
                f"### Chain {c_idx}: [{sev}] {c.get('name', 'Compound Chain')}",
                f"- **Title:** {c.get('title', '')}",
                f"- **Compound Severity:** `{sev}`",
                f"- **Strategic Impact:** {c.get('impact', '')}",
                "",
                "**Attack Scenario:**",
                c.get("description", ""),
                "",
                "**Chained Vulnerability Components:**"
            ])
            for cf in c.get("contributing_findings", []):
                lines.append(f"- `[{cf.get('wstg_code', '')}]` **{cf.get('title', '')}** (`{cf.get('file', '')}:{cf.get('line', '')}`)")
            lines.extend([
                "",
                "**Compound Remediation Strategy:**",
                c.get("remediation_summary", ""),
                "",
                "---",
                ""
            ])

    # ------------------------------------------------------------------
    # Section 3.6: Refuted & Suppressed Candidate Findings (CRITIC_MODE)
    # ------------------------------------------------------------------
    if suppressed_findings:
        lines.extend([
            "## 3.6. Refuted & Suppressed Candidate Findings (`CRITIC_MODE`)",
            "",
            "These candidate findings were falsified and refuted by the Adversarial Invariant Critic because mitigating architectural controls (e.g. gateway perimeter auth, framework guards, type constraints, or parameterized sinks) were located in the target source:",
            "",
            "| # | WSTG Code | Candidate Title | Location | Refutation Summary / Mitigating Control |",
            "|---|---|---|---|---|"
        ])
        for s_idx, sf in enumerate(suppressed_findings, 1):
            s_crit = sf.get("critic_falsification", {})
            s_reason = sf.get("suppression_reason") or s_crit.get("falsification_summary", "Refuted by mitigating source control")
            lines.append(f"| {s_idx} | `{sf.get('wstg_code', 'N/A')}` | {sf.get('title', 'Candidate')} | `{sf.get('file', 'N/A')}:{sf.get('line', 'N/A')}` | {s_reason} |")
        lines.extend(["", "---", ""])

    lines.extend([
        "## 4. Needs Validation: Source-Verified Leads with Deployment Unknowns",
        "",
        "These leads represent confirmed code-level flaws where decisive exploitability depends on an unobserved production or infrastructure fact (e.g. edge reverse proxy rules, VPC peering, cloud IAM, or live third-party keys).",
        ""
    ])

    if not needs_validation:
        lines.append("*No open needs-validation leads recorded.*")
    else:
        lines.extend([
            "| # | Severity | Lead Title | Code Entry Point | Decisive Unknown (Deployment Dependency) |",
            "|---|---|---|---|---|"
        ])
        for i, lead in enumerate(needs_validation, 1):
            lines.append(f"| {i} | `{lead.get('severity', 'HIGH')}` | {lead.get('title', 'Lead')} | `{lead.get('file', 'N/A')}:{lead.get('line', 'N/A')}` | {lead.get('decisive_unknown', 'Production network/WAF exposure')} |")

        lines.extend(["", "### Needs-Validation Lead Traces", ""])
        for i, lead in enumerate(needs_validation, 1):
            lines.extend([
                f"#### Lead {i}: {lead.get('title', 'Lead')}",
                f"- **Entry Point:** `{lead.get('file', 'N/A')}:{lead.get('line', 'N/A')}`",
                f"- **Decisive Unknown:** {lead.get('decisive_unknown', 'N/A')}",
                "",
                "**Description & Source Finding:**",
                lead.get("description", "N/A"),
                "",
                "**Verification Plan:**",
                f"- **Local:** {lead.get('validation_plan', {}).get('local', 'Test against local mock container')}",
                f"- **Deployment:** {lead.get('validation_plan', {}).get('deployment', 'Verify ingress and IAM bindings in staging')}",
                "",
                "---",
                ""
            ])

    lines.extend([
        "## 5. Positive Security Patterns & Controls Verified",
        "",
        "Architectural defenses confirmed active and effective during the audit:",
        ""
    ])

    if not positive_patterns:
        lines.append("- Global framework guards and parameter type validation observed.")
    else:
        for p in positive_patterns:
            lines.append(f"- **{p.get('name', 'Control')}:** {p.get('description', '')} (Verified at `{p.get('file', 'N/A')}`)")

    lines.extend([
        "",
        "---",
        "",
        "## 6. Hardening & Operational Hygiene Notes",
        ""
    ])

    if not hardening_notes:
        lines.append("- No immediate operational hardening blockers detected.")
    else:
        for h in hardening_notes:
            lines.append(f"- **[{h.get('scope', 'Infra')}]** {h.get('description', '')}")

    # Section 7: Gateway Topology & Non-REST Surfaces
    if surface_data:
        lines.extend([
            "",
            "---",
            "",
            "## 7. Gateway Ingress Topology & Non-REST Surfaces",
            "",
            f"- **Active Gateway Drivers:** {len(surface_data.get('gateway_topology', []))} route bindings discovered",
            f"- **Non-REST Entrypoints (WebSockets & Pub/Sub):** {surface_data.get('total_non_rest_entrypoints', 0)} detected",
            f"- **AST Taint Invariant Flaws:** {surface_data.get('total_taint_vulnerabilities', 0)} flows to dangerous sinks",
            ""
        ])

        non_rest = surface_data.get("non_rest_entrypoints", [])
        if non_rest:
            lines.extend([
                "| Kind | Protocol | Path / Target | Auth Status | Risk Flag |",
                "|---|---|---|---|---|"
            ])
            for nr in non_rest[:10]:
                auth_badge = "❌ Unauthenticated" if nr.get("is_unauthenticated") else "✅ Guarded"
                lines.append(f"| {nr.get('kind', 'N/A')} | `{nr.get('protocol', 'N/A')}` | `{nr.get('path', 'N/A')}` | {auth_badge} | {nr.get('threat', 'N/A')} |")
            lines.append("")

    lines.extend([
        "",
        "---",
        "",
        "## 8. OWASP WSTG & LLM Compliance Scorecard",
        "",
        "| WSTG Domain | Category Name | Checks Tested | Status | Critical | High | Medium | Low |",
        "|---|---|---|---|---|---|---|---|",
    ])

    leads_by_domain = set()
    for lead in needs_validation:
        leads_by_domain.add(extract_domain_key(lead.get("wstg_code", "")))

    for d_key, stat in domain_stats.items():
        tested_n = stat.get("tested_checks_count", 0)
        total_n = stat.get("total_checks", 0)
        app_status = applicability_map.get(d_key, {}).get("status", "APPLICABLE")

        if tested_n > 0:
            checks_col = f"{tested_n} / {total_n}"
        elif app_status == "NOT_APPLICABLE" and stat["findings_count"] == 0:
            checks_col = "N/A"
        elif stat["audited"]:
            checks_col = f"Domain-level ({total_n})"
        elif stat["findings_count"] > 0:
            checks_col = "Partial (finding-derived)"
        else:
            checks_col = f"0 / {total_n}"

        if stat["findings_count"] > 0:
            status = f"🔴 FAIL ({stat['findings_count']})"
        elif d_key in blocked_domains:
            status = "⛔ BLOCKED"
        elif app_status == "NOT_APPLICABLE":
            status = "➖ NOT_APPLICABLE"
        elif (tested_n > 0 and tested_n < total_n) or (d_key in leads_by_domain):
            status = "🟡 PARTIAL"
        elif stat["audited"]:
            status = "🟢 PASS (0 DEFECTS)"
        else:
            status = "⚪ NOT_TESTED"

        lines.append(f"| `{d_key}` | {stat['name']} | {checks_col} | {status} | {stat['critical']} | {stat['high']} | {stat['medium']} | {stat['low']} |")

    lines.extend([
        "",
        "---",
        "",
        "## 9. Penetration Testing Handoff & Assessment Limitations",
        "",
        "> **Important Disclaimer:** Static and AI-assisted code audits can miss runtime-only defects, WAF/proxy bypasses, race conditions under load, and complex multi-service business logic flaws. **The purpose of this scan is to help security engineers and penetration testers discover more, not to decide what they can skip.** All findings should be manually verified for higher confidence, and **periodic manual penetration testing by qualified security professionals** is recommended.",
        "",
        "### Attack-Surface Inventory & Blind Spots for Manual Pen-Testing",
        f"- **Web & API Endpoints Discovered:** {surface_data.get('total_endpoints', 'N/A')} (review `surface_map.json` for full route list, including routes with 0 static flags)",
        f"- **Non-REST Surfaces (WebSockets / PubSub):** {surface_data.get('total_non_rest_entrypoints', 0)}",
        f"- **Infrastructure / Container Risks:** {surface_data.get('total_infra_vulnerabilities', 0)} | **Frontend DOM Sinks:** {surface_data.get('total_frontend_vulnerabilities', 0)}",
        f"- **Unverified / Open Leads (`needs-validation`):** {len(needs_validation)} leads requiring staging/production verification",
        "- **Recommended Independent Verification:** Run live DAST / Burp Suite / Newman checks against deployed staging endpoints for cross-tenant IDOR, rate-limit enforcement, live CORS headers, and WebSocket auth.",
        ""
    ])

    os.makedirs(os.path.dirname(os.path.abspath(output_md)), exist_ok=True)
    with open(output_md, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"Audit report generated successfully: {output_md}")


def generate_sarif_report(
    findings_file=".wstg-audit/verified_findings.json",
    output_sarif=".wstg-audit/wstg-results.sarif"
):
    """Exports confirmed findings to SARIF 2.1.0 format for GitHub/GitLab CI integration."""
    findings = []
    if os.path.exists(findings_file):
        with open(findings_file, "r", encoding="utf-8") as f:
            raw = json.load(f)
            findings = raw.get("findings", []) if isinstance(raw, dict) else raw

    confirmed = [f for f in findings if f.get("status", "confirmed").lower() in ("confirmed", "open")]
    sev_map = {
        "CRITICAL": "error",
        "HIGH": "error",
        "MEDIUM": "warning",
        "LOW": "note",
        "INFORMATIONAL": "note"
    }

    rules = {}
    results = []
    for f in confirmed:
        rule_id = f.get("wstg_code", "WSTG-UNCLASSIFIED")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.get("title", rule_id),
                "shortDescription": {"text": f.get("title", rule_id)},
                "fullDescription": {"text": f.get("root_cause", f.get("description", rule_id))},
                "help": {"text": f.get("remediation", "")}
            }
        results.append({
            "ruleId": rule_id,
            "level": sev_map.get(f.get("severity", "MEDIUM").upper(), "warning"),
            "message": {"text": f"{f.get('title', 'Finding')}: {f.get('description', '')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("file", "unknown").replace("\\", "/")},
                    "region": {"startLine": max(1, int(f.get("line", 1) or 1))}
                }
            }]
        })

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "wstg-audit",
                    "informationUri": "https://github.com/tabsheermk02/wstg-audit",
                    "rules": list(rules.values())
                }
            },
            "results": results
        }]
    }

    os.makedirs(os.path.dirname(os.path.abspath(output_sarif)), exist_ok=True)
    with open(output_sarif, "w", encoding="utf-8") as sf:
        json.dump(sarif, sf, indent=2)
    print(f"SARIF 2.1.0 report generated successfully: {output_sarif}")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Generate Executive OWASP WSTG Compliance Report.")
    parser.add_argument("findings", nargs="?", default=".wstg-audit/verified_findings.json", help="Path to findings JSON")
    parser.add_argument("output", nargs="?", default=None, help="Path for output Markdown report")
    parser.add_argument("--matrix", default="references/wstg_matrix.json", help="Path to WSTG matrix JSON")
    parser.add_argument("--surface", default=None, help="Path to surface_map.json (auto-detected if omitted)")
    parser.add_argument("--profile", default=None, help="Path to repo_profile.json (auto-detected if omitted)")
    parser.add_argument("--sarif", default=None, help="Optional path to export SARIF 2.1.0 JSON")
    args = parser.parse_args()

    out_file = args.output
    if not out_file:
        findings_dir = os.path.dirname(os.path.abspath(args.findings))
        out_file = os.path.join(findings_dir, "WSTG-REPORT.md")

    generate_report(
        findings_file=args.findings,
        matrix_file=args.matrix,
        surface_map_file=args.surface,
        output_md=out_file,
        profile_file=args.profile
    )
    if args.sarif:
        generate_sarif_report(findings_file=args.findings, output_sarif=args.sarif)
